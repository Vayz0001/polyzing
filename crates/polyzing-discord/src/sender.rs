//! The Discord `Sender`: one alert per message through twilight-http, mentions only by the ids a
//! route names and the destination allows, and the silent flag (A §7.3, §7.4).
//!
//! twilight-http builds each request, its execute-webhook route and JSON body, and polyzing-net
//! sends it with a Discord client (`ClientKind::Discord`): to the fixed origin
//! `https://discord.com` or the admin's `POLYZING_DISCORD_PROXY` origin, 10 s in all, no redirect,
//! a bounded answer and no retry of its own. Every answer goes to the actor as a `SendOutcome`
//! (`crate::errors`). Each request asks `wait=true`, so the message id is stored.
//!
//! **Rendering.** A row renders from its inputs fixed at commit, so a retry sends the same message:
//! the transition and its rule version, which the sender reads for the trigger kind, the rule's
//! name and the mention of the route the alert went by: the first route to this destination
//! whose `min_severity` it meets, as the engine chose it (`policy::route_for`). Only the mention's ids that the
//! destination still allows are sent, each once. A row whose format is Machine gets the compact
//! Human format, since a Discord message is always read by people; the destinations API refuses
//! Machine-class Discord destinations, so this only guards rows of an older config. A digest row is one message. A row
//! that cannot be rendered, or a config that cannot be opened, is `failed(render)`; a rule
//! version the store cannot read now is a retry, recorded as `network`.
//!
//! **Rate limits.** An answer that empties the webhook's bucket (`X-RateLimit-Remaining: 0`),
//! or a 429, holds that webhook until its reset: a row sent to it before then gets
//! `Retry(after)` at once, as a 429 would, without a request. One request at a time reaches a
//! webhook (A §7.3), whichever destination names it, test messages included: a send takes the
//! webhook's turn, then checks the hold again, since the request before it may have set one. A
//! send that finds the turn taken does not queue, which could outlast the actor's send limit
//! unsent: it gets `Retry(after)` at once, after [`BUSY_RETRY`] or the hold, whichever is longer.
//!
//! The token is in the request path only: it is never logged, and `Debug` of a request shows the
//! origin alone.
//!
//! **Bot channels.** [`DiscordBot`] is the same client with the bot's token (A §7.4): it posts
//! each alert to a `discord_bot_channel` destination's channel as `POST /channels/{id}/messages`,
//! rendered as above with the same allowed mentions, one request at a time per channel and with
//! the same holds, plus one hold for the whole bot: a global 429 (`X-RateLimit-Global`,
//! `X-RateLimit-Scope: global` or the body's `global`), met on a post or a read, holds every
//! channel and every read of the token until it ends, without a request, and reads the guild, channel and role listings for the setup helpers
//! (`crate::setup`). The token goes only in an `Authorization: Bot` header marked sensitive, so
//! `Debug` of a request shows no token; it is never in a path, a log, an error or a `Debug`.
//! The token's own buffers are wiped when dropped, but not every copy: the header value and the
//! HTTP client's buffers are not, so a memory dump of the process can still hold it.
//! A new bot can post without ever connecting to the gateway: every call here is plain HTTP.

use std::collections::HashMap;
use std::fmt;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::{BoxFuture, try_join_all};
use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::SecretCipher;
use polyzing_core::ids::{RuleId, RuleVersion, TenantId};
use polyzing_core::render::discord::{self, DiscordMessage};
use polyzing_core::render::format::{
    HumanAlert, HumanFormat, RenderError, RenderSpec, default_fields,
};
use polyzing_core::rules::ast::Route as RuleRoute;
use polyzing_core::rules::ast::{FormatStyle, Mention, MentionId};
use polyzing_core::rules::catalog::TriggerKind;
use polyzing_core::severity::Severity;
use polyzing_delivery::registry::{FailureScope, SendOutcome, SendRequest, Sender};
use polyzing_net::http::{
    ClientKind, DiscordOrigin, DiscordOriginError, HttpClient, HttpError, Response,
};
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::outbox::{DeliveryContent, DeliveryError};
use polyzing_store::rules::{AllowedMentions, RuleStore, StoredDestination, StoredRuleVersion};
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize as _, Serialize};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use twilight_http::request::Method;
use twilight_http::routing::Route;
use url::Url;

use crate::errors::{bucket_wait, outcome, rate_limit_wait};
use crate::installations::open_channel;
use crate::webhook::{DiscordWebhook, open};
use polyzing_delivery::webhook::MIN_RETRY_AFTER;

/// The most alerts a digest message lists when its destination does not say (A §7.7).
pub const DEFAULT_DIGEST_ITEMS: NonZeroUsize = match NonZeroUsize::new(25) {
    Some(items) => items,
    None => NonZeroUsize::MIN,
};

/// How long a send waits when another request to the same webhook is in flight. A 429 uses
/// none of a row's tries, so this backs off without counting.
pub const BUSY_RETRY: Duration = MIN_RETRY_AFTER;

/// Reads the rule version an alert was made with; every `RuleStore` is one.
pub trait RuleVersions: Send + Sync {
    /// `tenant`'s rule `rule` at `version`, or `None` when there is none.
    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>>;
}

impl<S: RuleStore + Send + Sync> RuleVersions for S {
    fn rule_version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>> {
        Box::pin(RuleStore::rule_version(self, tenant, rule, version))
    }
}

/// Discord webhook destinations' `Sender`, over a Discord client and the instance's
/// `SecretCipher`. `Debug` shows no secret.
pub struct DiscordSender {
    cipher: SecretCipher,
    client: HttpClient,
    origin: DiscordOrigin,
    clock: Arc<dyn Clock>,
    rules: Arc<dyn RuleVersions>,
    public_url: Option<Url>,
    /// Webhooks and bot channels whose bucket is empty, by id, until their reset. Discord ids are
    /// unique across kinds, so one map serves both.
    held: Mutex<HashMap<NonZeroU64, UtcMillis>>,
    /// Each webhook's or bot channel's turn to send, by id, while someone holds or waits for it.
    turns: Mutex<HashMap<NonZeroU64, Arc<AsyncMutex<()>>>>,
}

/// What an execution came to: held back by the webhook's empty bucket, passed over for a busy
/// turn, or answered.
#[derive(Debug)]
pub(crate) enum Attempt {
    /// Nothing was sent: the webhook's bucket refills after this.
    Held(Duration),
    /// Nothing was sent: another request to the webhook is in flight, so Discord was not asked.
    /// The wait is the longer of [`BUSY_RETRY`] and the webhook's hold.
    Busy(Duration),
    /// Sent once; Discord's answer or what failed.
    Answered(Result<Response, HttpError>),
}

/// A webhook's turn to send; the map forgets the webhook when the turn ends.
struct Turn<'a> {
    turns: &'a Mutex<HashMap<NonZeroU64, Arc<AsyncMutex<()>>>>,
    webhook: NonZeroU64,
    guard: OwnedMutexGuard<()>,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        // Turns are only taken under this same lock and never waited for, so nobody else holds
        // a reference: the map's and this guard's are all there are.
        if Arc::strong_count(OwnedMutexGuard::mutex(&self.guard)) == 2 {
            turns.remove(&self.webhook);
        }
    }
}

impl fmt::Debug for DiscordSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordSender")
            .field("origin", &self.origin)
            .field("public_url", &self.public_url.as_ref().map(Url::as_str))
            .finish_non_exhaustive()
    }
}

/// Why a request could not be built: a bug.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// twilight-http refused the request.
    #[error("twilight-http could not build the request")]
    Twilight,
    /// The bot's `Authorization` header could not be made. Never names the token.
    #[error("the bot's authorization header could not be made")]
    Header,
    /// The path left the origin.
    #[error(transparent)]
    Origin(#[from] DiscordOriginError),
}

/// Why a row has no message.
#[derive(Debug, thiserror::Error)]
enum Unrendered {
    /// The rule version could not be read now.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The rule version is missing.
    #[error("the alert's rule version is missing")]
    NoRuleVersion,
    /// The stored format is not a `RenderSpec`.
    #[error("the stored format is not a render spec")]
    Spec,
    /// The renderer refused the alert.
    #[error(transparent)]
    Render(#[from] RenderError),
}

impl DiscordSender {
    /// A sender sealing with `cipher`, sending to `origin`, timed by `clock`, reading rule
    /// versions from `rules`, and linking to `public_url` when it is set.
    ///
    /// # Errors
    ///
    /// [`HttpError`] when the Discord client cannot be built.
    pub fn new(
        cipher: SecretCipher,
        origin: DiscordOrigin,
        clock: Arc<dyn Clock>,
        rules: Arc<dyn RuleVersions>,
        public_url: Option<Url>,
    ) -> Result<Self, HttpError> {
        let client = HttpClient::new(ClientKind::Discord(origin.clone()), Arc::clone(&clock))?;
        Ok(Self {
            cipher,
            client,
            origin,
            clock,
            rules,
            public_url,
            held: Mutex::new(HashMap::new()),
            turns: Mutex::new(HashMap::new()),
        })
    }

    /// The cipher destination configs are sealed with.
    pub(crate) const fn cipher(&self) -> &SecretCipher {
        &self.cipher
    }

    /// Executes `webhook` with the message `body` once, in the webhook's turn, waiting for the
    /// message, and notes a bucket the answer empties; held back without a request while the
    /// bucket is empty.
    pub(crate) async fn execute(
        &self,
        webhook: &DiscordWebhook,
        body: &impl Serialize,
    ) -> Result<Attempt, BuildError> {
        let request = self.request(webhook, body)?;
        Ok(self.attempt(webhook.id(), request).await)
    }

    /// Sends `request` to the webhook or bot channel `target` once, in its turn, and notes a
    /// bucket the answer empties; held back without a request while the bucket is empty.
    async fn attempt(&self, target: NonZeroU64, request: polyzing_net::http::Request) -> Attempt {
        // Waiting for a busy turn could outlast the actor's send limit and count as a timed-out
        // try that never reached Discord, so a busy target backs off like a held one.
        let Some(_turn) = self.try_turn(target) else {
            let wait = self.held_for(target, self.clock.now());
            return Attempt::Busy(wait.unwrap_or(BUSY_RETRY).max(BUSY_RETRY));
        };
        if let Some(wait) = self.held_for(target, self.clock.now()) {
            return Attempt::Held(wait);
        }
        let sent = self.client.send(request).await;
        if let Ok(response) = &sent
            && let Some(wait) = bucket_wait(response)
        {
            self.hold(target, self.clock.now().saturating_add(wait));
        }
        Attempt::Answered(sent)
    }

    /// The turn of `webhook`, a webhook or bot channel, to send, or `None` while another request
    /// to it is in flight.
    fn try_turn(&self, webhook: NonZeroU64) -> Option<Turn<'_>> {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        let guard = Arc::clone(turns.entry(webhook).or_default())
            .try_lock_owned()
            .ok()?;
        Some(Turn {
            turns: &self.turns,
            webhook,
            guard,
        })
    }

    /// The execute-webhook request of `body`, built by twilight-http, on this sender's origin.
    fn request(
        &self,
        webhook: &DiscordWebhook,
        body: &impl Serialize,
    ) -> Result<polyzing_net::http::Request, BuildError> {
        let route = Route::ExecuteWebhook {
            thread_id: None,
            token: webhook.token(),
            wait: Some(true),
            with_components: None,
            webhook_id: webhook.id().get(),
        };
        let built = twilight_http::request::Request::builder(&route)
            .json(body)
            .build()
            .map_err(|_| BuildError::Twilight)?;
        let body = built.body().ok_or(BuildError::Twilight)?.to_vec();
        let path = format!("/api/v{}/{}", twilight_http::API_VERSION, built.path());
        Ok(self.origin.post_json(&path, body)?)
    }

    /// The bot request of `route`, built by twilight-http with `body` as JSON when there is one,
    /// on this sender's origin, with `token` in a sensitive `Authorization` header.
    ///
    /// Twilight builds the method, path and body only: its request is `Debug` with every header
    /// shown, so the token goes on the final request alone, marked sensitive as it is attached.
    fn bot_request(
        &self,
        token: &BotToken,
        route: &Route<'_>,
        body: Option<&impl Serialize>,
    ) -> Result<polyzing_net::http::Request, BuildError> {
        let mut builder = twilight_http::request::Request::builder(route);
        if let Some(body) = body {
            builder = builder.json(body);
        }
        let built = builder.build().map_err(|_| BuildError::Twilight)?;
        let path = format!("/api/v{}/{}", twilight_http::API_VERSION, built.path());
        let mut request = match built.method() {
            Method::Get => {
                // The client sends only to its origin, so a path that leaves it is refused there.
                let url = Url::parse(&format!("{}{path}", self.origin))
                    .map_err(|_| BuildError::Origin(DiscordOriginError::Path))?;
                polyzing_net::http::Request::get(url)
            }
            Method::Post => {
                let body = built.body().ok_or(BuildError::Twilight)?.to_vec();
                self.origin.post_json(&path, body)?
            }
            _ => return Err(BuildError::Twilight),
        };
        // The header types are named through twilight's map, as this crate depends on neither
        // http nor reqwest.
        let mut headers = empty_like(built.headers());
        let authorization = token.authorization();
        headers.insert(
            "authorization",
            header_value(&authorization).ok_or(BuildError::Header)?,
        );
        for value in headers.values_mut() {
            value.set_sensitive(true);
        }
        for (name, value) in &headers {
            request = request.header(name.clone(), value.clone());
        }
        Ok(request)
    }

    /// How long `webhook` is held at `now`, forgetting holds that have ended.
    fn held_for(&self, webhook: NonZeroU64, now: UtcMillis) -> Option<Duration> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|_, until| *until > now);
        held.get(&webhook)
            .map(|until| until.saturating_duration_since(now))
    }

    fn hold(&self, webhook: NonZeroU64, until: UtcMillis) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = held.entry(webhook).or_insert(until);
        *entry = (*entry).max(until);
    }

    /// The message of `request`'s row.
    async fn render(&self, request: &SendRequest<'_>) -> Result<DiscordMessage, Unrendered> {
        let delivery = request.delivery;
        let public_url = self.public_url.as_ref();
        match &delivery.content {
            DeliveryContent::Transition(transition) => {
                let version = self
                    .version(request.tenant, transition.rule_id, transition.rule_version)
                    .await?;
                let trigger = version.body.trigger.kind;
                let format = human_format(&delivery.render_spec, trigger)?;
                let mention = route_mention(&version, request.destination, transition.severity);
                let alert = HumanAlert {
                    transition,
                    trigger,
                    rule_name: version.body.name.as_str(),
                };
                Ok(discord::alert(
                    &alert,
                    &format,
                    mention.as_ref(),
                    delivery.notify,
                    public_url,
                )?)
            }
            DeliveryContent::Digest { members, .. } => {
                let mut keys: Vec<(RuleId, RuleVersion)> = members
                    .iter()
                    .map(|member| (member.transition.rule_id, member.transition.rule_version))
                    .collect();
                keys.sort_unstable();
                keys.dedup();
                let versions = try_join_all(
                    keys.iter()
                        .map(|(rule, version)| self.version(request.tenant, *rule, *version)),
                )
                .await?;
                let mut alerts = Vec::with_capacity(members.len());
                for member in members {
                    let key = (member.transition.rule_id, member.transition.rule_version);
                    let at = keys
                        .binary_search(&key)
                        .map_err(|_| Unrendered::NoRuleVersion)?;
                    let version = versions.get(at).ok_or(Unrendered::NoRuleVersion)?;
                    alerts.push(HumanAlert {
                        transition: &member.transition,
                        trigger: version.body.trigger.kind,
                        rule_name: version.body.name.as_str(),
                    });
                }
                let max_items = request
                    .destination
                    .digest_max_items
                    .and_then(|items| NonZeroUsize::try_from(items).ok())
                    .unwrap_or(DEFAULT_DIGEST_ITEMS);
                Ok(discord::digest(
                    &alerts,
                    max_items,
                    delivery.notify,
                    public_url,
                )?)
            }
        }
    }

    async fn version(
        &self,
        tenant: TenantId,
        rule: RuleId,
        version: RuleVersion,
    ) -> Result<StoredRuleVersion, Unrendered> {
        self.rules
            .rule_version(tenant, rule, version)
            .await?
            .ok_or(Unrendered::NoRuleVersion)
    }
}

impl Sender for DiscordSender {
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let destination = request.destination.id;
            let delivery = request.delivery.id;
            let Ok(webhook) = open(&self.cipher, request.tenant, request.destination) else {
                tracing::error!(
                    %destination,
                    %delivery,
                    "a Discord webhook destination's config cannot be opened: the delivery fails as failed(render)"
                );
                return RENDER_FAILURE;
            };
            if let Some(wait) = self.held_for(webhook.id(), self.clock.now()) {
                return SendOutcome::Retry {
                    after: Some(wait),
                    error: DeliveryError::Http(429),
                };
            }
            let message = match rendered(self, &request).await {
                Ok(message) => message,
                Err(outcome) => return outcome,
            };
            sent_outcome(&request, self.execute(&webhook, &message).await)
        })
    }
}

/// What an attempt for `request`'s row came to, as the actor reads it.
fn sent_outcome(request: &SendRequest<'_>, attempt: Result<Attempt, BuildError>) -> SendOutcome {
    let destination = request.destination.id;
    let delivery = request.delivery.id;
    match attempt {
        Ok(Attempt::Held(wait)) => SendOutcome::Retry {
            after: Some(wait),
            error: DeliveryError::Http(429),
        },
        Ok(Attempt::Busy(wait)) => {
            // The outcome stays `Http(429)` so the actor spends none of the row's tries,
            // but Discord never answered: log and count it apart from a real 429.
            tracing::debug!(%destination, %delivery, ?wait, "a Discord webhook or channel is busy with another request: the send backs off without a request");
            metrics::counter!("discord_webhook_busy_total").increment(1);
            SendOutcome::Retry {
                after: Some(wait),
                error: DeliveryError::Http(429),
            }
        }
        Ok(Attempt::Answered(sent)) => outcome(&sent),
        Err(error) => {
            tracing::error!(%error, %destination, %delivery, "a Discord request cannot be built");
            RENDER_FAILURE
        }
    }
}

/// The message of `request`'s row, or the outcome that ends the send without one.
async fn rendered(
    sender: &DiscordSender,
    request: &SendRequest<'_>,
) -> Result<DiscordMessage, SendOutcome> {
    let destination = request.destination.id;
    let delivery = request.delivery.id;
    match sender.render(request).await {
        Ok(message) => Ok(message),
        Err(Unrendered::Store(error)) => {
            tracing::warn!(%error, %destination, %delivery, "a Discord delivery's rule version cannot be read now");
            Err(SendOutcome::Retry {
                after: None,
                error: DeliveryError::Network,
            })
        }
        Err(error) => {
            tracing::error!(
                %error,
                %destination,
                %delivery,
                "a Discord delivery cannot be rendered: it fails as failed(render)"
            );
            Err(RENDER_FAILURE)
        }
    }
}

/// The longest bot token accepted; Discord's are about 72 characters.
pub const MAX_BOT_TOKEN_LEN: usize = 256;

/// The Discord bot's token, read from `POLYZING_DISCORD_TOKEN_FILE`, and the bot's application id,
/// which the token's first part holds. `Debug` shows the application id only; the token reaches
/// nothing but the `Authorization` header and the gateway.
#[derive(Clone)]
pub struct BotToken {
    token: SecretString,
    application: NonZeroU64,
}

/// Why a text is not a bot token. Never echoes the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum BotTokenError {
    /// Empty, or only white space.
    #[error("the bot token is empty")]
    Empty,
    /// Longer than [`MAX_BOT_TOKEN_LEN`], or holding a character a token never has.
    #[error("the bot token holds characters a Discord bot token never has, or is too long")]
    Characters,
    /// Not three parts separated by dots.
    #[error("a Discord bot token has three parts separated by dots")]
    Shape,
    /// The first part is not the base64 of the bot's id.
    #[error("the first part of the bot token does not hold the bot's id")]
    Id,
}

impl BotToken {
    /// The token in `text`, surrounding white space and a trailing newline ignored.
    ///
    /// # Errors
    ///
    /// [`BotTokenError`] when `text` is not shaped as a bot token: three dot-separated parts of
    /// base64 characters, the first one the bot's id.
    pub fn parse(text: &str) -> Result<Self, BotTokenError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(BotTokenError::Empty);
        }
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"-_+/=.".contains(&byte);
        if text.len() > MAX_BOT_TOKEN_LEN || !text.bytes().all(allowed) {
            return Err(BotTokenError::Characters);
        }
        let parts: Vec<&str> = text.split('.').collect();
        let [id, _, _] = parts.as_slice() else {
            return Err(BotTokenError::Shape);
        };
        if parts.iter().any(|part| part.is_empty()) {
            return Err(BotTokenError::Shape);
        }
        let application = decoded_id(id).ok_or(BotTokenError::Id)?;
        Ok(Self {
            token: SecretString::from(text),
            application,
        })
    }

    /// The bot's application id, which the invite URL names.
    #[must_use]
    pub const fn application_id(&self) -> NonZeroU64 {
        self.application
    }

    /// The token itself, for the gateway's identify (U19a).
    #[must_use]
    pub(crate) fn expose(&self) -> &str {
        self.token.expose_secret()
    }

    /// The `Authorization` header's value, in a buffer wiped on drop. The header made from it, and
    /// the transport's copies, are not wiped.
    fn authorization(&self) -> Zeroizing<String> {
        let token = self.expose();
        let mut value = Zeroizing::new(String::with_capacity(4 + token.len()));
        value.push_str("Bot ");
        value.push_str(token);
        value
    }
}

impl fmt::Debug for BotToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotToken")
            .field("application", &self.application)
            .finish_non_exhaustive()
    }
}

/// The id a token's first part holds: base64, padded or not, of a decimal Discord id.
fn decoded_id(part: &str) -> Option<NonZeroU64> {
    let mut decoded = Vec::with_capacity(part.len());
    let (mut bits, mut held) = (0_u32, 0_u32);
    for byte in part.trim_end_matches('=').bytes() {
        let six = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(six);
        held += 6;
        if held >= 8 {
            held -= 8;
            decoded.push(u8::try_from(bits >> held).ok()?);
            bits &= (1 << held) - 1;
        }
    }
    let text = std::str::from_utf8(&decoded).ok()?;
    snowflake(text)
}

/// A Discord id written as Discord writes it: decimal, no sign, no leading zero, not 0.
pub(crate) fn snowflake(text: &str) -> Option<NonZeroU64> {
    text.parse::<NonZeroU64>()
        .ok()
        .filter(|id| id.to_string() == text)
}

/// The header value `text`, of the type the caller names; `None` for one a header cannot hold.
fn header_value<V>(text: &str) -> Option<V>
where
    V: for<'v> TryFrom<&'v str>,
{
    V::try_from(text).ok()
}

/// An empty map of the type `map` would be.
fn empty_like<M: Default>(_map: Option<&M>) -> M {
    M::default()
}

/// Whether `response` is a global 429: a limit on everything the token sends, every channel and
/// every read, not one route's bucket. Discord says so in `X-RateLimit-Global`, in
/// `X-RateLimit-Scope: global` or in the body's `global`.
fn global_limit(response: &Response) -> bool {
    /// Only the flag is read; Discord's error body has more members.
    #[derive(serde::Deserialize)]
    struct Limited {
        global: bool,
    }
    if response.status.as_u16() != 429 {
        return false;
    }
    let header = |name: &str, global: &str| {
        response
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(global))
    };
    header("x-ratelimit-global", "true")
        || header("x-ratelimit-scope", "global")
        || (!response.truncated
            && serde_json::from_slice::<Limited>(&response.body).is_ok_and(|body| body.global))
}

/// Why a bot read gave no answer. Never names the token.
#[derive(Debug, thiserror::Error)]
pub enum BotReadError {
    /// The request could not be built.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// The request failed on the way.
    #[error("Discord could not be reached: {0}")]
    Http(#[from] HttpError),
    /// Discord answered something other than 2xx.
    #[error("Discord answered HTTP {0}")]
    Status(u16),
    /// The answer was cut or not what Discord documents.
    #[error("Discord's answer could not be read")]
    Unreadable,
    /// A global rate limit holds every request of the bot for this long; none was sent.
    #[error("Discord is rate limiting the bot for {} s more", .0.as_secs().max(1))]
    RateLimited(Duration),
    /// Discord lists more than one listing reads, this many at most; the part read is not used.
    #[error("Discord lists more than {0} entries, the most one listing reads")]
    TooMany(usize),
}

/// The Discord bot: the Discord client with the bot's token. It sends `discord_bot_channel`
/// deliveries as their `Sender`, and reads what the setup helpers list. `Debug` shows no secret.
pub struct DiscordBot {
    sender: Arc<DiscordSender>,
    token: BotToken,
    /// When a global rate limit on the token ends: until then no request of the bot is sent.
    global: Mutex<Option<UtcMillis>>,
}

impl fmt::Debug for DiscordBot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscordBot")
            .field("sender", &self.sender)
            .field("token", &self.token)
            .finish()
    }
}

impl DiscordBot {
    /// The bot with `token`, sending and reading through `sender`'s client, cipher and rules.
    #[must_use]
    pub const fn new(sender: Arc<DiscordSender>, token: BotToken) -> Self {
        Self {
            sender,
            token,
            global: Mutex::new(None),
        }
    }

    /// How long a global rate limit still holds the bot, forgetting one that has ended.
    fn global_wait(&self) -> Option<Duration> {
        let now = self.now();
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        let until = (*global).filter(|until| *until > now);
        *global = until;
        until.map(|until| until.saturating_duration_since(now))
    }

    /// Holds every request of the bot when `response` is a global 429, for the wait it asks.
    fn note_global(&self, response: &Response) {
        if !global_limit(response) {
            return;
        }
        let wait = rate_limit_wait(response).unwrap_or(MIN_RETRY_AFTER);
        let until = self.now().saturating_add(wait);
        tracing::warn!(
            ?wait,
            "Discord answered a global rate limit: every request of the bot waits"
        );
        let mut global = self.global.lock().unwrap_or_else(PoisonError::into_inner);
        *global = Some((*global).map_or(until, |held| held.max(until)));
    }

    /// The bot's application id.
    #[must_use]
    pub const fn application_id(&self) -> NonZeroU64 {
        self.token.application_id()
    }

    /// The cipher destination configs are sealed with.
    pub(crate) fn cipher(&self) -> &SecretCipher {
        self.sender.cipher()
    }

    /// The time now, on the bot's clock.
    pub(crate) fn now(&self) -> UtcMillis {
        self.sender.clock.now()
    }

    /// Reads `route` as JSON, once, without a retry.
    pub(crate) async fn read<T: DeserializeOwned>(
        &self,
        route: &Route<'_>,
    ) -> Result<T, BotReadError> {
        if let Some(wait) = self.global_wait() {
            return Err(BotReadError::RateLimited(wait));
        }
        let request = self.sender.bot_request(&self.token, route, None::<&()>)?;
        let response = self.sender.client.send(request).await?;
        self.note_global(&response);
        let status = response.status.as_u16();
        if !(200..=299).contains(&status) {
            return Err(BotReadError::Status(status));
        }
        if response.truncated {
            return Err(BotReadError::Unreadable);
        }
        serde_json::from_slice(&response.body).map_err(|_| BotReadError::Unreadable)
    }

    /// Posts the message `body` to `channel` once, in the channel's turn; held back without a
    /// request while the channel's bucket is empty.
    pub(crate) async fn post(
        &self,
        channel: NonZeroU64,
        body: &impl Serialize,
    ) -> Result<Attempt, BuildError> {
        let route = Route::CreateMessage {
            channel_id: channel.get(),
        };
        if let Some(wait) = self.global_wait() {
            return Ok(Attempt::Held(wait));
        }
        let request = self.sender.bot_request(&self.token, &route, Some(body))?;
        let attempt = self.sender.attempt(channel, request).await;
        if let Attempt::Answered(Ok(response)) = &attempt {
            self.note_global(response);
        }
        Ok(attempt)
    }
}

impl Sender for DiscordBot {
    fn send<'a>(&'a self, request: SendRequest<'a>) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let Ok(channel) = open_channel(self.cipher(), request.tenant, request.destination)
            else {
                tracing::error!(
                    destination = %request.destination.id,
                    delivery = %request.delivery.id,
                    "a Discord bot channel destination's config cannot be opened: the delivery fails as failed(render)"
                );
                return RENDER_FAILURE;
            };
            let channel = channel.channel_key();
            let held = self.sender.held_for(channel, self.sender.clock.now());
            if let Some(wait) = held.into_iter().chain(self.global_wait()).max() {
                return SendOutcome::Retry {
                    after: Some(wait),
                    error: DeliveryError::Http(429),
                };
            }
            let message = match rendered(&self.sender, &request).await {
                Ok(message) => message,
                Err(outcome) => return outcome,
            };
            // An immediate alert gets the gateway's buttons (U19a); a digest lists many alerts,
            // so no one alert's buttons fit it.
            let message = match &request.delivery.content {
                DeliveryContent::Transition(transition) => {
                    message.with_buttons(transition.alert_id, request.destination.id)
                }
                DeliveryContent::Digest { .. } => message,
            };
            sent_outcome(&request, self.post(channel, &message).await)
        })
    }
}

const RENDER_FAILURE: SendOutcome = SendOutcome::Permanent {
    error: DeliveryError::Render,
    scope: FailureScope::Delivery,
};

/// The Human format of a stored `spec` for alerts of `trigger`; a Machine spec gets the compact
/// default.
fn human_format(spec: &serde_json::Value, trigger: TriggerKind) -> Result<HumanFormat, Unrendered> {
    match RenderSpec::deserialize(spec).map_err(|_| Unrendered::Spec)? {
        RenderSpec::Human(format) => Ok(format),
        RenderSpec::Machine(_) => Ok(HumanFormat {
            style: FormatStyle::Compact,
            fields: default_fields(trigger, FormatStyle::Compact),
        }),
    }
}

/// The mention of the route an alert of `severity` went by to `destination` in `version`,
/// keeping only the ids the destination allows now.
fn route_mention(
    version: &StoredRuleVersion,
    destination: &StoredDestination,
    severity: Severity,
) -> Option<Mention> {
    let routes = version.body.routes.as_deref().unwrap_or_default();
    route_for(routes, destination, severity)?
        .mention
        .as_ref()
        .map(|mention| allowed(mention, &destination.mentions))
}

/// The route of a saved rule body that `policy::route_for` picks from the compiled routes: the
/// first route to `destination` whose `min_severity` (absent: info) `severity` meets, else the
/// first route to it. The sender has the stored body, not the compiled rule.
fn route_for<'a>(
    routes: &'a [RuleRoute],
    destination: &StoredDestination,
    severity: Severity,
) -> Option<&'a RuleRoute> {
    let mut to = routes
        .iter()
        .filter(|route| route.destination == destination.id);
    let first = to.clone().next();
    to.find(|route| severity >= route.min_severity.unwrap_or(Severity::Info))
        .or(first)
}

/// `mention` with only the ids `allowed` names, each once and sorted, so a repeated id cannot
/// get past the destination's 25-id cap or Discord's 2,000-character content limit.
fn allowed(mention: &Mention, allowed: &AllowedMentions) -> Mention {
    let keep = |ids: &[MentionId], allowed: &[MentionId]| -> Vec<MentionId> {
        let mut kept: Vec<MentionId> = ids
            .iter()
            .filter(|id| allowed.binary_search(id).is_ok())
            .copied()
            .collect();
        kept.sort_unstable();
        kept.dedup();
        kept
    };
    Mention {
        roles: keep(&mention.roles, allowed.roles()),
        users: keep(&mention.users, allowed.users()),
        min_severity: mention.min_severity,
    }
}

#[cfg(test)]
mod tests {
    use polyzing_core::crypto::MasterKey;
    use polyzing_testkit::clock::ManualClock;

    use super::*;

    struct NoRules;

    impl RuleVersions for NoRules {
        fn rule_version(
            &self,
            _tenant: TenantId,
            _rule: RuleId,
            _version: RuleVersion,
        ) -> BoxFuture<'_, StoreResult<Option<StoredRuleVersion>>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test]
    async fn a_busy_turn_is_not_a_held_bucket() {
        let sender = DiscordSender::new(
            MasterKey::generate().unwrap().secret_cipher().unwrap(),
            DiscordOrigin::discord(),
            Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH)),
            Arc::new(NoRules),
            None,
        )
        .unwrap();
        let webhook =
            DiscordWebhook::parse_url("https://discordapp.com/api/webhooks/42/t0k-En_").unwrap();
        let body = serde_json::json!({"content": "hi"});
        let _turn = sender.try_turn(webhook.id()).unwrap();
        let attempt = sender.execute(&webhook, &body).await.unwrap();
        assert!(
            matches!(attempt, Attempt::Busy(wait) if wait == BUSY_RETRY),
            "{attempt:?}"
        );

        sender.hold(
            webhook.id(),
            UtcMillis::UNIX_EPOCH.saturating_add(Duration::from_secs(7)),
        );
        let attempt = sender.execute(&webhook, &body).await.unwrap();
        assert!(
            matches!(attempt, Attempt::Busy(wait) if wait == Duration::from_secs(7)),
            "{attempt:?}"
        );
    }

    #[tokio::test]
    async fn without_the_proxy_setting_requests_go_to_discord() {
        let sender = DiscordSender::new(
            MasterKey::generate().unwrap().secret_cipher().unwrap(),
            DiscordOrigin::discord(),
            Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH)),
            Arc::new(NoRules),
            None,
        )
        .unwrap();
        let webhook =
            DiscordWebhook::parse_url("https://discordapp.com/api/webhooks/42/t0k-En_").unwrap();
        let request = sender
            .request(&webhook, &serde_json::json!({"content": "hi"}))
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://discord.com/api/v10/webhooks/42/t0k-En_?wait=true"
        );
        assert!(!format!("{request:?}").contains("t0k-En_"));
    }

    #[test]
    fn a_bot_request_holds_the_token_only_in_a_sensitive_header() {
        let sender = DiscordSender::new(
            MasterKey::generate().unwrap().secret_cipher().unwrap(),
            DiscordOrigin::discord(),
            Arc::new(ManualClock::new(UtcMillis::UNIX_EPOCH)),
            Arc::new(NoRules),
            None,
        )
        .unwrap();
        let token = BotToken::parse("MTIzNDU2Nzg5MDEyMzQ1Njc4.Zz9fake.sentinel-signature").unwrap();
        let read = Route::GetGuilds {
            after: None,
            before: None,
            limit: None,
            shard: None,
        };
        let post = Route::CreateMessage { channel_id: 42 };
        let requests = [
            sender.bot_request(&token, &read, None::<&()>).unwrap(),
            sender
                .bot_request(&token, &post, Some(&serde_json::json!({"content": "hi"})))
                .unwrap(),
        ];
        for request in requests {
            let shown = format!("{request:?}");
            assert!(!shown.contains("sentinel-signature"), "{shown}");
            assert!(!shown.contains("MTIzNDU2Nzg5MDEyMzQ1Njc4"), "{shown}");
            assert!(shown.contains("\"authorization\": Sensitive"), "{shown}");
        }
    }
}
