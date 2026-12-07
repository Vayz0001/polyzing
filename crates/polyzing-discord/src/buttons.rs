//! Message buttons "Mute 1 h (here)", "Snooze rule 1 h" and "Acknowledge", as a pure
//! `(Principal, Interaction) -> Response` handler (A §7.4, milestone 2).
//!
//! A press arrives from the gateway as a twilight interaction and is parsed here, at the
//! boundary, into an [`Interaction`]: only message-component presses are kept. [`handle`] decides
//! from the principal and the press alone: a member without the authority gets a refusal, a
//! `custom_id` PolyZing did not make gets one too, and anything else names the [`ButtonId`] to
//! run. [`Buttons::run`] then does it against the store:
//!
//! - **Mute 1 h (here)** mutes the alert's wallet, or else its market, on the destination the
//!   message went to (`MuteTarget::Destination`), so other destinations keep delivering.
//! - **Snooze rule 1 h** mutes the alert's rule on every Human destination (`MuteTarget::Human`):
//!   a mute never stops a fire, so webhooks, SSE and pull keep receiving.
//! - **Acknowledge** marks a flood trip or a built-in system rule's alert acknowledged, as the API
//!   does, and refuses any other alert; a flood trip's acknowledgement then reaches the engine,
//!   which lifts the destination's hold.
//!
//! Every button belongs to its destination: a destination that was deleted or is no longer active,
//! or a press from another channel than the destination's, is refused and nothing changes.
//!
//! Trust boundary: the alert a `custom_id` names is not checked against the destination it names.
//! Discord delivers only `custom_id`s of components on the bot's own messages, which name the
//! alert and destination they were sent for, so a member cannot forge the pair. What is enforced
//! here is the tenant (the guild must be the tenant's, and the alert is read in that tenant only),
//! the member's authority, and that the press came from the destination's own channel. Mutes
//! spare alerts at or above the tenant's quiet `bypass_at` (critical by default), as the API's
//! mutes do. Every answer is ephemeral: only the member who pressed sees it.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use polyzing_core::clock::{Clock, UtcMillis};
use polyzing_core::crypto::SecretCipher;
use polyzing_core::destination::{DestinationKind, DestinationStatus};
use polyzing_core::ids::{AlertId, RuleId, TenantId};
use polyzing_core::render::discord::{ButtonAction, ButtonId};
use polyzing_core::rules::ast::{MuteBody, MuteSubject, MuteTarget};
use polyzing_core::schedule::default_bypass;
use polyzing_core::seams::{Activation, DiscordGuildId, DiscordRoleId, EngineControl};
use polyzing_core::severity::Severity;
use polyzing_store::alerts::{AlertDetail, AlertOrigin, AlertStore};
use polyzing_store::discord::DiscordInstallationStore;
use polyzing_store::error::StoreError;
use polyzing_store::rules::{
    DestinationStore, MuteStore, RuleStore, ScheduleStore, TenantSettingsStore,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Map, Value, json};
use twilight_model::application::interaction::{
    Interaction as TwilightInteraction, InteractionData, InteractionType,
};
use twilight_model::guild::Permissions;
use twilight_model::id::Id;
use twilight_model::id::marker::{ApplicationMarker, ChannelMarker, InteractionMarker, UserMarker};

use crate::authz::{Authority, Principal};
use crate::installations::open_channel;

/// How long a button's mute or snooze lasts.
pub const BUTTON_MUTE: Duration = Duration::from_secs(3_600);

/// Discord's epoch, the first millisecond of 2015, in Unix milliseconds: a snowflake's timestamp
/// counts from it.
const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;

/// A button press, parsed from the gateway's interaction. `Debug` never shows the interaction
/// token, which answers the press for 15 minutes.
#[derive(Clone)]
pub struct Interaction {
    id: Id<InteractionMarker>,
    application: Id<ApplicationMarker>,
    token: SecretString,
    guild: Option<DiscordGuildId>,
    channel: Option<Id<ChannelMarker>>,
    user: Option<Id<UserMarker>>,
    permissions: Option<Permissions>,
    roles: Vec<DiscordRoleId>,
    custom_id: String,
}

impl fmt::Debug for Interaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interaction")
            .field("id", &self.id)
            .field("guild", &self.guild)
            .field("channel", &self.channel)
            .field("user", &self.user)
            .field("permissions", &self.permissions)
            .field("roles", &self.roles)
            .field("custom_id", &self.custom_id)
            .finish_non_exhaustive()
    }
}

impl Interaction {
    /// The button press `interaction` is, or `None` when it is anything else: a command, a
    /// modal or a ping.
    #[must_use]
    pub fn button(interaction: TwilightInteraction) -> Option<Self> {
        if interaction.kind != InteractionType::MessageComponent {
            return None;
        }
        // In a guild only the member's own user counts: Discord's top-level `user` belongs to
        // direct messages, and a guild press without its member's user has no principal.
        let user = if interaction.guild_id.is_some() {
            interaction
                .member
                .as_ref()
                .and_then(|member| member.user.as_ref())
                .map(|user| user.id)
        } else {
            interaction.user.as_ref().map(|user| user.id)
        };
        let channel = interaction.channel.as_ref().map(|channel| channel.id);
        let (permissions, roles) = interaction.member.map_or((None, Vec::new()), |member| {
            (member.permissions, member.roles)
        });
        let Some(InteractionData::MessageComponent(data)) = interaction.data else {
            return None;
        };
        Some(Self {
            id: interaction.id,
            application: interaction.application_id,
            token: SecretString::from(interaction.token),
            guild: interaction.guild_id,
            channel,
            user,
            permissions,
            roles,
            custom_id: data.custom_id,
        })
    }

    /// The interaction's id, unique per press.
    #[must_use]
    pub const fn id(&self) -> Id<InteractionMarker> {
        self.id
    }

    /// The application it was sent to: the bot's, whose webhook carries follow-up messages.
    #[must_use]
    pub const fn application(&self) -> Id<ApplicationMarker> {
        self.application
    }

    /// When Discord made it, read from its id.
    #[must_use]
    pub fn created_at(&self) -> UtcMillis {
        let millis = (self.id.get() >> 22).saturating_add(DISCORD_EPOCH_MS);
        UtcMillis::from_millis(i64::try_from(millis).unwrap_or(i64::MAX))
    }

    /// The guild it was pressed in; `None` in a direct message.
    #[must_use]
    pub const fn guild(&self) -> Option<DiscordGuildId> {
        self.guild
    }

    /// The channel it was pressed in.
    #[must_use]
    pub const fn channel(&self) -> Option<Id<ChannelMarker>> {
        self.channel
    }

    /// The member who pressed: in a guild, the user Discord sent with the member, else none.
    #[must_use]
    pub const fn user(&self) -> Option<Id<UserMarker>> {
        self.user
    }

    /// The member's permissions in the channel, as Discord computed them.
    #[must_use]
    pub const fn permissions(&self) -> Option<Permissions> {
        self.permissions
    }

    /// The roles the member holds in the guild, as Discord sent them; none outside a guild.
    #[must_use]
    pub fn roles(&self) -> &[DiscordRoleId] {
        &self.roles
    }

    /// The pressed button's `custom_id`, as the client sent it.
    #[must_use]
    pub fn custom_id(&self) -> &str {
        &self.custom_id
    }

    /// The token that answers the press.
    pub(crate) fn token(&self) -> &str {
        self.token.expose_secret()
    }
}

/// What a press comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Response {
    /// Run this button.
    Run(ButtonId),
    /// Refuse, telling only the member why.
    Refuse(Refusal),
}

/// Why a press did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// The member has neither Manage Guild nor Administrator, and the guild's button allowlist
    /// names neither them nor a role they hold.
    NotAllowed,
    /// The `custom_id` is not one PolyZing made.
    Malformed,
    /// The destination the message went to was deleted.
    DestinationGone,
    /// The destination is disabled or suspended.
    DestinationOff,
    /// The press came from another channel than the destination's.
    OtherChannel,
    /// The alert is gone: pruned, or never this tenant's.
    AlertGone,
    /// The alert is neither a flood trip nor the built-in system rule's, so there is nothing to
    /// acknowledge: it closes by itself.
    NotAcknowledgeable,
    /// The alert names no wallet or market to mute.
    NothingToMute,
    /// PolyZing could not do it now.
    Unavailable,
}

impl Refusal {
    /// What the member reads.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotAllowed => {
                "Only members with the Manage Server permission, or a role or user allowed on PolyZing's Discord bot page, can use PolyZing's buttons."
            }
            Self::Malformed => "PolyZing does not know this button.",
            Self::DestinationGone => {
                "This channel's PolyZing destination was deleted, so its buttons do nothing."
            }
            Self::DestinationOff => {
                "This channel's PolyZing destination is disabled; turn it back on in PolyZing first."
            }
            Self::OtherChannel => "This button belongs to another channel's destination.",
            Self::AlertGone => "PolyZing no longer has this alert.",
            Self::NotAcknowledgeable => "Only system alerts and flood trips are acknowledged.",
            Self::NothingToMute => {
                "This alert names no wallet or market to mute; snooze the rule instead."
            }
            Self::Unavailable => "PolyZing could not do that just now. Try again in a moment.",
        }
    }
}

/// Whether a saved mute is in effect yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Applied {
    /// The engine runs with it now.
    Active,
    /// Saved, but the engine has not taken it yet: it applies with the engine's next config
    /// change or restart, as a web save does.
    Pending,
}

/// What a button did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Done {
    /// Muted the alert's wallet on this destination for [`BUTTON_MUTE`].
    MutedWallet(Applied),
    /// Muted the alert's market on this destination for [`BUTTON_MUTE`].
    MutedMarket(Applied),
    /// Snoozed the alert's rule on every Human destination for [`BUTTON_MUTE`].
    Snoozed(Applied),
    /// Acknowledged the alert.
    Acknowledged,
}

impl Done {
    /// What the member reads.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::MutedWallet(Applied::Active) => "Muted this wallet in this channel for 1 h.",
            Self::MutedWallet(Applied::Pending) => {
                "Saved a 1 h mute of this wallet in this channel; PolyZing has not applied it yet, so an alert may still arrive for a moment."
            }
            Self::MutedMarket(Applied::Active) => "Muted this market in this channel for 1 h.",
            Self::MutedMarket(Applied::Pending) => {
                "Saved a 1 h mute of this market in this channel; PolyZing has not applied it yet, so an alert may still arrive for a moment."
            }
            Self::Snoozed(Applied::Active) => {
                "Snoozed this rule for 1 h on every Discord and human destination; webhooks keep receiving."
            }
            Self::Snoozed(Applied::Pending) => {
                "Saved a 1 h snooze of this rule; PolyZing has not applied it yet, so an alert may still arrive for a moment. Webhooks keep receiving."
            }
            Self::Acknowledged => "Acknowledged.",
        }
    }
}

/// The pure button handler: what `principal`'s press `interaction` comes to. The authority is
/// checked first, so a member who may not act learns nothing about the button.
#[must_use]
pub fn handle(principal: &Principal, interaction: &Interaction) -> Response {
    if principal.authority == Authority::Refused {
        return Response::Refuse(Refusal::NotAllowed);
    }
    interaction
        .custom_id()
        .parse::<ButtonId>()
        .map_or(Response::Refuse(Refusal::Malformed), Response::Run)
}

/// Everything the buttons read and write.
pub trait ButtonStore:
    AlertStore
    + DestinationStore
    + MuteStore
    + RuleStore
    + ScheduleStore
    + TenantSettingsStore
    + DiscordInstallationStore
    + Send
    + Sync
{
}

impl<S> ButtonStore for S where
    S: AlertStore
        + DestinationStore
        + MuteStore
        + RuleStore
        + ScheduleStore
        + TenantSettingsStore
        + DiscordInstallationStore
        + Send
        + Sync
{
}

/// Runs buttons against the store, telling the engine of each change.
pub struct Buttons<S> {
    store: S,
    engine: Arc<dyn EngineControl>,
    cipher: SecretCipher,
    clock: Arc<dyn Clock>,
}

impl<S> fmt::Debug for Buttons<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buttons").finish_non_exhaustive()
    }
}

impl<S: ButtonStore> Buttons<S> {
    /// Buttons over `store`, activating saves through `engine`, opening bot channel configs
    /// with `cipher` and timed by `clock`.
    #[must_use]
    pub fn new(
        store: S,
        engine: Arc<dyn EngineControl>,
        cipher: SecretCipher,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            engine,
            cipher,
            clock,
        }
    }

    /// Runs `button`, pressed by `principal` as `interaction`.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] when it did nothing.
    pub async fn run(
        &self,
        principal: &Principal,
        interaction: &Interaction,
        button: ButtonId,
    ) -> Result<Done, Refusal> {
        let tenant = principal.tenant;
        self.check_destination(principal, interaction, button)
            .await?;
        let alert = self
            .store
            .alert(tenant, button.alert)
            .await
            .map_err(|error| unavailable(&error, "read the alert"))?
            .ok_or(Refusal::AlertGone)?;
        let now = self.clock.now();
        match button.action {
            ButtonAction::MuteHere => {
                let (subject, muted) = mute_subject(&alert).ok_or(Refusal::NothingToMute)?;
                let target = MuteTarget::Destination(button.destination);
                let applied = self.mute(tenant, subject, target, now).await?;
                Ok(match muted {
                    Muted::Wallet => Done::MutedWallet(applied),
                    Muted::Market => Done::MutedMarket(applied),
                })
            }
            ButtonAction::SnoozeRule => {
                let subject = MuteSubject::Rule(alert.summary.rule);
                Ok(Done::Snoozed(
                    self.mute(tenant, subject, MuteTarget::Human, now).await?,
                ))
            }
            ButtonAction::Acknowledge => {
                self.acknowledge(tenant, &alert, now).await?;
                Ok(Done::Acknowledged)
            }
        }
    }

    /// Checks that `button`'s destination is the tenant's, active, and the bot channel the
    /// press came from.
    async fn check_destination(
        &self,
        principal: &Principal,
        interaction: &Interaction,
        button: ButtonId,
    ) -> Result<(), Refusal> {
        let destination = self
            .store
            .destination(principal.tenant, button.destination)
            .await
            .map_err(|error| unavailable(&error, "read the destination"))?
            .ok_or(Refusal::DestinationGone)?;
        if destination.kind != DestinationKind::DiscordBotChannel {
            return Err(Refusal::OtherChannel);
        }
        if destination.status != DestinationStatus::Active {
            return Err(Refusal::DestinationOff);
        }
        let Ok(channel) = open_channel(&self.cipher, principal.tenant, &destination) else {
            tracing::error!(
                destination = %destination.id,
                "a Discord bot channel destination's config cannot be opened: its button does nothing"
            );
            return Err(Refusal::Unavailable);
        };
        if channel.guild() != principal.guild || Some(channel.channel()) != interaction.channel() {
            return Err(Refusal::OtherChannel);
        }
        Ok(())
    }

    /// Saves a mute of `subject` on `target` for [`BUTTON_MUTE`] from `now` and activates it,
    /// saying whether it is in effect yet.
    async fn mute(
        &self,
        tenant: TenantId,
        subject: MuteSubject,
        target: MuteTarget,
        now: UtcMillis,
    ) -> Result<Applied, Refusal> {
        let spare_at = self
            .spare_at(tenant)
            .await
            .map_err(|error| unavailable(&error, "read the quiet hours"))?;
        let mute = MuteBody {
            subject,
            target,
            spare_at,
            expires_at: Some(now.saturating_add(BUTTON_MUTE)),
        };
        let (_, revision) = self
            .store
            .create_mute(tenant, &mute, now)
            .await
            .map_err(|error| unavailable(&error, "save the mute"))?;
        // The mute is saved either way; an engine that does not take it now activates it with
        // its next config change or restart, as a web save does.
        match self.engine.activate(tenant, revision).await {
            Ok(Activation::Active(_)) => Ok(Applied::Active),
            Ok(Activation::Pending { .. }) => Ok(Applied::Pending),
            Err(error) => {
                tracing::warn!(%error, %tenant, "a button's mute was saved but not activated yet");
                Ok(Applied::Pending)
            }
        }
    }

    /// Acknowledges `alert` when it is a flood trip or the built-in system rule's, as the API
    /// does; a flood trip's acknowledgement then reaches the engine. Any other alert is refused
    /// and nothing is written.
    async fn acknowledge(
        &self,
        tenant: TenantId,
        alert: &AlertDetail,
        now: UtcMillis,
    ) -> Result<(), Refusal> {
        let id: AlertId = alert.summary.id;
        let flood = matches!(alert.summary.origin, AlertOrigin::FloodTrip { .. });
        if !flood && !self.is_system_rule(tenant, alert.summary.rule).await? {
            return Err(Refusal::NotAcknowledgeable);
        }
        self.store
            .acknowledge(tenant, id, now)
            .await
            .map_err(|error| unavailable(&error, "acknowledge the alert"))?;
        if flood {
            // Acknowledging again keeps the first time, so pressing again signals the engine again.
            self.engine
                .acknowledge_flood(tenant, id)
                .await
                .map_err(|error| {
                    tracing::warn!(%error, %tenant, alert = %id, "a flood trip's acknowledgement did not reach the engine");
                    Refusal::Unavailable
                })?;
        }
        Ok(())
    }

    /// Whether `rule` is the tenant's built-in system rule.
    async fn is_system_rule(&self, tenant: TenantId, rule: RuleId) -> Result<bool, Refusal> {
        Ok(self
            .store
            .rule(tenant, rule)
            .await
            .map_err(|error| unavailable(&error, "read the alert's rule"))?
            .is_some_and(|rule| rule.built_in))
    }

    /// The `spare_at` of a mute that does not say: the `bypass_at` of the tenant's default
    /// quiet schedule, else critical; the API's default (A §6.1).
    async fn spare_at(&self, tenant: TenantId) -> Result<Severity, StoreError> {
        let settings = self.store.tenant_settings(tenant).await?;
        let Some(schedule) = settings.default_quiet_schedule else {
            return Ok(default_bypass());
        };
        Ok(self
            .store
            .schedule(tenant, schedule)
            .await?
            .map_or_else(default_bypass, |stored| stored.schedule.bypass_at()))
    }
}

/// The wallet, or else the market, the alert's latest facts name, and what muting it does. A
/// rule test's facts are the catalog's example, whose ids are made up, so it names neither.
fn mute_subject(alert: &AlertDetail) -> Option<(MuteSubject, Muted)> {
    if alert.summary.origin == AlertOrigin::Test {
        return None;
    }
    let facts = &alert.transitions.last()?.transition.facts;
    subject(facts, "wallet")
        .map(|wallet| (wallet, Muted::Wallet))
        .or_else(|| subject(facts, "market").map(|market| (market, Muted::Market)))
}

/// Which of an alert's subjects "Mute 1 h (here)" mutes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Muted {
    Wallet,
    Market,
}

/// The mute subject `name` (`wallet` or `market`) of the fact of that name, when it parses.
fn subject(facts: &Map<String, Value>, name: &str) -> Option<MuteSubject> {
    let value = facts.get(name)?.as_str()?;
    serde_json::from_value(json!({ name: value })).ok()
}

fn unavailable(error: &StoreError, doing: &'static str) -> Refusal {
    tracing::warn!(%error, doing, "a Discord button could not run now");
    Refusal::Unavailable
}
