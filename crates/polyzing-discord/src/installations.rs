//! Guild installations per tenant, with self-host auto-claim at startup and when the setup page
//! opens, and guild admission for `discord_bot_channel` destinations (A §7.4, milestone 2).
//!
//! **Installations.** A guild the bot is in belongs to the tenant that claimed it first
//! (`polyzing_store::discord`). Self-host has one tenant, the instance's default, and claims every
//! guild the bot is in for it: at startup ([`Installations::claim_all`]) and each time its guilds
//! are listed (`crate::setup`), so a guild the bot joined since shows up when the page opens. No
//! other tenant ever claims, so a second tenant sees only guilds given to it explicitly.
//!
//! **Config.** A bot channel's config is `{"guild_id": "<id>", "channel_id": "<id>"}`, both
//! Discord ids as decimal strings, unknown members refused. It holds no secret, but it is sealed
//! like every destination config, bound to its tenant and destination, so another tenant's
//! destination cannot be opened as this one. The `target` is `<guild>/<channel>`.
//!
//! **Admission.** `prepare` admits a guild only if the tenant owns it, and a channel only if
//! Discord says it is a text or announcement channel of that guild where the bot may post (View
//! Channel, Send Messages and Embed Links after the channel's overwrites, as `crate::setup`
//! computes them), so a tenant can neither name another tenant's guild nor reach one of its
//! channels through a guild of its own, and a read-only channel is refused when it is saved rather
//! than failing at its first alert. A guild the tenant does not own and one nobody owns are refused
//! alike, and so are a channel of another guild and one the bot cannot post in, so a refusal never
//! tells who owns what. The channel check gives up after 15 s on the `Clock` as Unavailable, so a
//! slow Discord cannot hold the destination's lock for the sum of its reads' timeouts.
//!
//! **Verify.** `verify` posts a test message, which pings nobody, and reports Discord's answer.

use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use polyzing_core::clock::Clock;
use polyzing_core::crypto::{SealContext, SealedSecret, SecretCipher};
use polyzing_core::ids::{DestinationId, TenantId};
use polyzing_core::seams::{DiscordChannelId, DiscordGuildId};
use polyzing_delivery::kinds::{
    ConfigProblem, ConfigUnreadable, DestinationKindOps, PrepareError, PreparedConfig,
    VerifyOutcome,
};
use polyzing_store::discord::DiscordInstallationStore;
use polyzing_store::error::{StoreError, StoreResult};
use polyzing_store::rules::StoredDestination;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use twilight_http::routing::Route;

use crate::errors::rate_limit_wait;
use crate::sender::{Attempt, BotReadError, DiscordBot, snowflake};
use crate::setup::{Overwrite, bot_guilds, is_postable, postable};
use crate::webhook::TEST_MESSAGE;

/// How long a channel check may take in all. Its reads run one after another, each with the HTTP
/// client's own timeout, and prepare holds the destination's lock meanwhile, so the whole check
/// gets one deadline on the [`Clock`] rather than the sum of its reads' timeouts.
const CHANNEL_CHECK_DEADLINE: Duration = Duration::from_secs(15);

/// A bot channel destination's config: a channel of a guild.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BotChannel {
    guild: DiscordGuildId,
    channel: DiscordChannelId,
}

impl BotChannel {
    /// The guild.
    #[must_use]
    pub const fn guild(&self) -> DiscordGuildId {
        self.guild
    }

    /// The channel.
    #[must_use]
    pub const fn channel(&self) -> DiscordChannelId {
        self.channel
    }

    /// The channel's id, the key of its turn and its holds in the sender.
    pub(crate) const fn channel_key(&self) -> NonZeroU64 {
        self.channel.into_nonzero()
    }

    /// The config as stored and as the API shows it: both ids as decimal strings.
    fn public(&self) -> Value {
        let mut public = Map::new();
        public.insert("guild_id".to_owned(), self.guild.to_string().into());
        public.insert("channel_id".to_owned(), self.channel.to_string().into());
        Value::Object(public)
    }

    fn read(plaintext: &[u8]) -> Result<Self, ConfigUnreadable> {
        let sealed: Sealed = serde_json::from_slice(plaintext).map_err(|_| ConfigUnreadable)?;
        Ok(Self {
            guild: id_of(&sealed.guild_id).ok_or(ConfigUnreadable)?,
            channel: id_of(&sealed.channel_id).ok_or(ConfigUnreadable)?,
        })
    }
}

/// The sealed form.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    guild_id: String,
    channel_id: String,
}

fn id_of<T>(text: &str) -> Option<twilight_model::id::Id<T>> {
    snowflake(text).map(twilight_model::id::Id::from)
}

/// The config of `tenant`'s bot channel `destination`, opened with `cipher`.
pub(crate) fn open_channel(
    cipher: &SecretCipher,
    tenant: TenantId,
    destination: &StoredDestination,
) -> Result<BotChannel, ConfigUnreadable> {
    let context = SealContext {
        tenant,
        destination: destination.id,
    };
    let sealed = SealedSecret::from_bytes(destination.config_enc.clone());
    let plaintext = cipher
        .open(context, &sealed)
        .map_err(|_| ConfigUnreadable)?;
    BotChannel::read(plaintext.expose_secret())
}

/// Why the bot's guilds could not be claimed.
#[derive(Debug, thiserror::Error)]
pub enum ClaimError {
    /// Discord did not list them.
    #[error(transparent)]
    Discord(#[from] BotReadError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The guild installations of one instance: its store, the bot that lists guilds, and the
/// self-host tenant that claims them.
pub struct Installations<S> {
    store: S,
    bot: Arc<DiscordBot>,
    clock: Arc<dyn Clock>,
    self_host: TenantId,
}

impl<S> std::fmt::Debug for Installations<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Installations")
            .field("bot", &self.bot)
            .field("self_host", &self.self_host)
            .finish_non_exhaustive()
    }
}

impl<S: DiscordInstallationStore + Send + Sync> Installations<S> {
    /// Installations in `store`, listed by `bot`, claimed for `self_host` at `clock`'s time.
    #[must_use]
    pub fn new(store: S, bot: Arc<DiscordBot>, clock: Arc<dyn Clock>, self_host: TenantId) -> Self {
        Self {
            store,
            bot,
            clock,
            self_host,
        }
    }

    /// The bot.
    #[must_use]
    pub const fn bot(&self) -> &Arc<DiscordBot> {
        &self.bot
    }

    /// Claims every guild the bot is in for the self-host tenant, except those another tenant
    /// owns, and returns how many it owns of them.
    ///
    /// # Errors
    ///
    /// [`ClaimError`] when Discord does not list the guilds or the store fails.
    pub async fn claim_all(&self) -> Result<usize, ClaimError> {
        let listed = bot_guilds(&self.bot).await?;
        let ids: Vec<DiscordGuildId> = listed.iter().map(|guild| guild.id).collect();
        Ok(self.claim(self.self_host, &ids).await?.len())
    }

    /// Claims `guilds` for `tenant` when it is the self-host tenant, and returns every guild
    /// `tenant` owns, ascending.
    pub(crate) async fn claim(
        &self,
        tenant: TenantId,
        guilds: &[DiscordGuildId],
    ) -> StoreResult<Vec<DiscordGuildId>> {
        if tenant == self.self_host {
            self.store
                .claim_guilds(tenant, guilds, self.clock.now())
                .await?;
        }
        self.store.installed_guilds(tenant).await
    }

    /// The store, for the guilds' button allowlists.
    pub(crate) const fn store(&self) -> &S {
        &self.store
    }

    /// The time now, on the installations' clock.
    pub(crate) fn now(&self) -> polyzing_core::clock::UtcMillis {
        self.clock.now()
    }

    /// Whether `tenant` owns `guild`.
    pub(crate) async fn admits(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> StoreResult<bool> {
        self.store.owns_guild(tenant, guild).await
    }
}

/// What Discord says of a channel; only these members are read.
#[derive(Deserialize)]
struct ChannelInfo {
    #[serde(rename = "type")]
    kind: u8,
    guild_id: Option<DiscordGuildId>,
    /// Discord always sends it for a guild channel; one without it is not read as open.
    permission_overwrites: Option<Vec<Overwrite>>,
}

/// The `discord_bot_channel` destination kind: admits the tenant's own guilds and their channels
/// the bot may post in, seals configs, shows them and verifies them with a test message.
#[derive(Debug)]
pub struct DiscordBotChannelKind<S> {
    installs: Arc<Installations<S>>,
}

impl<S> DiscordBotChannelKind<S> {
    /// The kind, admitting through `installs` and sending through its bot.
    #[must_use]
    pub const fn new(installs: Arc<Installations<S>>) -> Self {
        Self { installs }
    }
}

impl<S: DiscordInstallationStore + Send + Sync> DiscordBotChannelKind<S> {
    async fn prepare_for(
        &self,
        tenant: TenantId,
        id: DestinationId,
        config: &Value,
        current: Option<&StoredDestination>,
    ) -> Result<PreparedConfig, PrepareError> {
        if current.is_some_and(|current| current.id != id) {
            return Err(invalid(
                "",
                "the stored destination is not the destination being prepared",
            ));
        }
        let channel = requested(config)?;
        if !self.installs.admits(tenant, channel.guild).await? {
            return Err(invalid(
                "/guild_id",
                "the bot is not installed in this guild for this account; add it with the invite link on the Discord bot page",
            ));
        }
        self.check_channel(channel).await?;
        let plaintext = serde_json::to_vec(&Sealed {
            guild_id: channel.guild.to_string(),
            channel_id: channel.channel.to_string(),
        })
        .map_err(|_| {
            PrepareError::Unavailable("the bot channel config could not be written".to_owned())
        })?;
        let context = SealContext {
            tenant,
            destination: id,
        };
        let sealed = self
            .installs
            .bot
            .cipher()
            .seal(context, &plaintext)
            .map_err(|error| {
                PrepareError::Unavailable(format!(
                    "the bot channel config could not be sealed: {error}"
                ))
            })?;
        Ok(PreparedConfig {
            sealed: sealed.as_bytes().to_vec(),
            target: format!("{}/{}", channel.guild, channel.channel),
            public: channel.public(),
            reveal: None,
        })
    }

    /// Whether `channel` is a text or announcement channel of its guild where the bot may post:
    /// see it, send messages and embed links, after the channel's overwrites.
    async fn postable(&self, channel: BotChannel) -> Result<bool, BotReadError> {
        let bot = &self.installs.bot;
        let route = Route::GetChannel {
            channel_id: channel.channel.get(),
        };
        let info: ChannelInfo = bot.read(&route).await?;
        if info.guild_id != Some(channel.guild) || !is_postable(info.kind) {
            return Ok(false);
        }
        let overwrites = info
            .permission_overwrites
            .as_deref()
            .ok_or(BotReadError::Unreadable)?;
        let allowed = postable(bot, channel.guild, &[overwrites]).await?;
        Ok(allowed == [true])
    }

    /// Asks Discord whether the bot may post in `channel`, giving up at
    /// [`CHANNEL_CHECK_DEADLINE`].
    async fn check_channel(&self, channel: BotChannel) -> Result<(), PrepareError> {
        let refused = || {
            invalid(
                "/channel_id",
                "the bot cannot post in this channel of this guild; pick a text channel where it has View Channel, Send Messages and Embed Links",
            )
        };
        let checked = tokio::select! {
            checked = self.postable(channel) => checked,
            () = self.installs.clock.sleep(CHANNEL_CHECK_DEADLINE) => {
                return Err(PrepareError::Unavailable(format!(
                    "Discord did not finish the channel check within {} s; try again",
                    CHANNEL_CHECK_DEADLINE.as_secs()
                )));
            }
        };
        match checked {
            Ok(true) => Ok(()),
            Ok(false) | Err(BotReadError::Status(403 | 404)) => Err(refused()),
            Err(BotReadError::Status(401)) => Err(PrepareError::Unavailable(
                "Discord refused the bot token (HTTP 401); check POLYZING_DISCORD_TOKEN_FILE"
                    .to_owned(),
            )),
            Err(error) => Err(PrepareError::Unavailable(format!(
                "the channel could not be checked: {error}"
            ))),
        }
    }

    async fn verify_for(&self, tenant: TenantId, destination: &StoredDestination) -> VerifyOutcome {
        let bot = &self.installs.bot;
        let Ok(channel) = open_channel(bot.cipher(), tenant, destination) else {
            return failed("The destination's config cannot be opened.".to_owned());
        };
        let message = json!({
            "content": TEST_MESSAGE,
            "allowed_mentions": {"parse": []},
        });
        let response = match bot.post(channel.channel_key(), &message).await {
            Ok(Attempt::Answered(Ok(response))) => response,
            Ok(Attempt::Held(wait) | Attempt::Busy(wait)) => {
                return failed(format!(
                    "Discord is rate limiting this channel; try again in {} s.",
                    wait.as_secs().max(1)
                ));
            }
            Ok(Attempt::Answered(Err(error))) => {
                return failed(format!("The test message was not delivered: {error}."));
            }
            Err(_) => return failed("The test message could not be built.".to_owned()),
        };
        let status = response.status.as_u16();
        match status {
            200..=299 => VerifyOutcome::Verified,
            401 => failed(
                "Discord refused the bot token (HTTP 401); check POLYZING_DISCORD_TOKEN_FILE."
                    .to_owned(),
            ),
            403 => failed(
                "The bot may not post in this channel (HTTP 403); give it View Channel, Send Messages and Embed Links there."
                    .to_owned(),
            ),
            404 => failed(
                "Discord does not know this channel (HTTP 404); it may have been deleted."
                    .to_owned(),
            ),
            429 => failed(format!(
                "Discord is rate limiting this channel (HTTP 429); try again in {} s.",
                rate_limit_wait(&response).map_or(60, |wait| wait.as_secs().max(1))
            )),
            _ => failed(format!("Discord answered HTTP {status}.")),
        }
    }
}

impl<S: DiscordInstallationStore + Send + Sync> DestinationKindOps for DiscordBotChannelKind<S> {
    fn prepare<'a>(
        &'a self,
        tenant: TenantId,
        id: DestinationId,
        config: &'a Value,
        current: Option<&'a StoredDestination>,
    ) -> BoxFuture<'a, Result<PreparedConfig, PrepareError>> {
        Box::pin(self.prepare_for(tenant, id, config, current))
    }

    /// The guild and channel ids.
    fn public_config(
        &self,
        tenant: TenantId,
        destination: &StoredDestination,
    ) -> Result<Value, ConfigUnreadable> {
        Ok(open_channel(self.installs.bot.cipher(), tenant, destination)?.public())
    }

    fn verify<'a>(
        &'a self,
        tenant: TenantId,
        destination: &'a StoredDestination,
    ) -> BoxFuture<'a, VerifyOutcome> {
        Box::pin(self.verify_for(tenant, destination))
    }
}

/// The channel a config names, every member at fault named.
fn requested(config: &Value) -> Result<BotChannel, PrepareError> {
    let Value::Object(members) = config else {
        return Err(invalid("", "must be a JSON object"));
    };
    let mut problems = Vec::new();
    // A member's name is never echoed, as for every destination config.
    if members
        .keys()
        .any(|name| name != "guild_id" && name != "channel_id")
    {
        problems.push(problem(
            "",
            "unknown field: the config holds only guild_id and channel_id",
        ));
    }
    let mut id = |name: &str| match members.get(name) {
        Some(Value::String(text)) => {
            let id = snowflake(text);
            if id.is_none() {
                problems.push(problem(&format!("/{name}"), "must be a Discord id"));
            }
            id
        }
        Some(_) => {
            problems.push(problem(&format!("/{name}"), "must be a string"));
            None
        }
        None => {
            problems.push(problem(&format!("/{name}"), "required"));
            None
        }
    };
    let guild = id("guild_id");
    let channel = id("channel_id");
    match (guild, channel) {
        (Some(guild), Some(channel)) if problems.is_empty() => Ok(BotChannel {
            guild: guild.into(),
            channel: channel.into(),
        }),
        _ => Err(PrepareError::Invalid(problems)),
    }
}

fn failed(detail: String) -> VerifyOutcome {
    VerifyOutcome::Failed { detail }
}

fn problem(pointer: &str, detail: impl Into<String>) -> ConfigProblem {
    ConfigProblem {
        pointer: pointer.to_owned(),
        detail: detail.into(),
    }
}

fn invalid(pointer: &str, detail: impl Into<String>) -> PrepareError {
    PrepareError::Invalid(vec![problem(pointer, detail)])
}
