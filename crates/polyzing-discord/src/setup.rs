//! The bot's setup helpers: invite URL and guild, channel and mentionable-role listings filtered
//! by installations, as the `DiscordSetup` web part (A §7.4, milestone 2).
//!
//! The invite URL adds the bot with View Channel, Send Messages and Embed Links and nothing else.
//! It always points at `https://discord.com`, since a person opens it, never at the admin's
//! `POLYZING_DISCORD_PROXY` origin. Every listing is read from Discord through the bot
//! (`crate::sender::DiscordBot`), each time, and filtered by the tenant's installations
//! (`crate::installations`): listing guilds first claims every guild the bot is in for the
//! self-host tenant, and a guild the tenant does not own answers `NotInstalled` without a request
//! to Discord, as an unknown guild does. Names are Discord's, untrusted text that pages escape.
//!
//! The channel listing keeps the text and announcement channels where the bot may post: Discord's
//! permission hierarchy, computed here from the guild's roles, the bot's member and each channel's
//! overwrites (@everyone, then the bot's roles, then the bot itself), must leave it View Channel,
//! Send Messages and Embed Links, as alerts are embeds. A destination's channel is checked alike
//! when it is saved (`crate::installations`). The roles come from `GET /guilds/{id}/roles`, never
//! from the guild object, which emojis and stickers can make longer than the client reads; that
//! object is read for its owner only when the roles deny a channel, and a bot whose ownership
//! cannot be read is taken not to own the guild, which can only deny it more. A bot under a timeout
//! (`communication_disabled_until`, read against the clock) posts nowhere until it ends.
//!
//! A guild's button allowlist (U19b) is read and edited in the store alone, after the same
//! admission as a listing: a guild the tenant does not own answers `NotInstalled`.
//!
//! A listing's answer is read up to the Discord client's body limit (64 KiB); a guild with so many
//! channels or roles that the answer is cut answers `Unavailable`. Guilds are read 50 a page, at
//! most 1,000 in all: a bot in more answers `Unavailable` and claims nothing, never a part of them.

use std::num::NonZeroU64;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{
    BotStatus, ButtonAllow, DiscordChannel, DiscordChannelId, DiscordGuild, DiscordGuildId,
    DiscordRole, DiscordRoleId, DiscordSetup, DiscordSetupError,
};
use polyzing_store::discord::{AllowOutcome, DiscordInstallationStore};
use polyzing_store::error::StoreError;
use serde::Deserialize;
use twilight_http::routing::Route;
use twilight_model::guild::Permissions;
use twilight_model::id::Id;
use twilight_model::id::marker::{GenericMarker, RoleMarker, UserMarker};
use twilight_model::util::Timestamp;
use url::Url;

use crate::installations::Installations;
use crate::sender::{BotReadError, DiscordBot};

/// The invite's permissions: View Channel (1 << 10), Send Messages (1 << 11) and Embed Links
/// (1 << 14).
pub const INVITE_PERMISSIONS: u64 = (1 << 10) | (1 << 11) | (1 << 14);

/// What the bot needs in a channel to post an alert, which is an embed: what the invite asks for.
const POST: Permissions = Permissions::from_bits_truncate(INVITE_PERMISSIONS);

/// A permission overwrite's `type`: of a role, or of one member.
const ROLE_OVERWRITE: u8 = 0;
const MEMBER_OVERWRITE: u8 = 1;

/// Guilds asked for per page: a page of 50 stays well under the client's 64 KiB answer limit,
/// where Discord's most (200) might not.
const GUILD_PAGE: u16 = 50;

/// The most guild pages read in one listing: a self-hosted bot is in a few guilds.
const MAX_GUILD_PAGES: usize = 20;

/// The most guilds one listing reads.
const MAX_GUILDS: usize = GUILD_PAGE as usize * MAX_GUILD_PAGES;

/// Discord's `GUILD_TEXT` and `GUILD_ANNOUNCEMENT` channel types, the ones a bot channel
/// destination posts in.
const POSTABLE: [u8; 2] = [0, 5];

/// Whether a channel of Discord type `kind` is one a bot channel destination posts in.
pub(crate) fn is_postable(kind: u8) -> bool {
    POSTABLE.contains(&kind)
}

/// The URL that adds the bot of `application` to a guild with [`INVITE_PERMISSIONS`].
///
/// # Errors
///
/// None in practice: the URL is fixed but for two numbers.
pub fn invite_url(application: NonZeroU64) -> Result<Url, url::ParseError> {
    Url::parse(&format!(
        "https://discord.com/oauth2/authorize?client_id={application}&scope=bot&permissions={INVITE_PERMISSIONS}"
    ))
}

/// A guild as Discord lists it; only these members are read.
#[derive(Deserialize)]
struct ListedGuild {
    id: DiscordGuildId,
    name: String,
}

/// A channel as Discord lists it.
#[derive(Deserialize)]
struct ListedChannel {
    id: DiscordChannelId,
    #[serde(rename = "type")]
    kind: u8,
    name: Option<String>,
    position: Option<i64>,
    /// Discord always sends it for a guild channel; one without it is not read as open.
    permission_overwrites: Option<Vec<Overwrite>>,
}

/// A channel's permission overwrite, of a role (the guild's id for @everyone) or of a member.
#[derive(Clone, Copy, Deserialize)]
pub(crate) struct Overwrite {
    id: Id<GenericMarker>,
    #[serde(rename = "type")]
    kind: u8,
    allow: Permissions,
    deny: Permissions,
}

/// The bot's user, as `GET /users/@me` gives it.
#[derive(Deserialize)]
struct CurrentUser {
    id: Id<UserMarker>,
}

/// A guild's owner, as `GET /guilds/{id}` gives it. Only the owner is read, but the answer is the
/// whole guild, emojis and stickers included, which a large guild makes too long to read.
#[derive(Deserialize)]
struct GuildOwner {
    owner_id: Id<UserMarker>,
}

/// A role's permissions, as `GET /guilds/{id}/roles` lists them.
#[derive(Deserialize)]
struct RolePermissions {
    id: Id<RoleMarker>,
    permissions: Permissions,
}

/// The bot's member in a guild: its roles, and the end of a timeout it is under.
#[derive(Deserialize)]
struct BotMemberRoles {
    roles: Vec<Id<RoleMarker>>,
    #[serde(default)]
    communication_disabled_until: Option<Timestamp>,
}

/// The bot in one guild: what it may do there before any channel's overwrites (Discord's
/// "Permission Hierarchy"), and who it is for the overwrites.
pub(crate) struct BotMember {
    guild: u64,
    user: u64,
    roles: Vec<u64>,
    base: Permissions,
    /// When a timeout on the bot ends, in microseconds since the Unix epoch.
    timed_out_until: Option<i64>,
}

impl BotMember {
    /// The bot of `user`, holding `roles`, in `guild` with `guild_roles`, as one of its
    /// members; the owner is [`Self::owning`].
    fn new(guild: u64, user: u64, guild_roles: &[RolePermissions], roles: Vec<u64>) -> Self {
        let held = guild_roles
            .iter()
            .filter(|role| role.id.get() == guild || roles.contains(&role.id.get()))
            .fold(Permissions::empty(), |base, role| base | role.permissions);
        let base = if held.contains(Permissions::ADMINISTRATOR) {
            Permissions::all()
        } else {
            held
        };
        Self {
            guild,
            user,
            roles,
            base,
            timed_out_until: None,
        }
    }

    /// Whether the bot is under a timeout at `now`, which leaves a member only View Channel and
    /// Read Message History. Discord times out neither the owner nor an administrator.
    fn timed_out(&self, now: UtcMillis) -> bool {
        !self.base.contains(Permissions::ADMINISTRATOR)
            && self
                .timed_out_until
                .is_some_and(|until| until > now.as_millis().saturating_mul(1_000))
    }

    /// What the bot may do in a channel with `overwrites`: @everyone's overwrite, then its roles'
    /// together, then its own, each denying before it allows.
    fn in_channel(&self, overwrites: &[Overwrite]) -> Permissions {
        if self.base.contains(Permissions::ADMINISTRATOR) {
            return Permissions::all();
        }
        let apply = |permissions: Permissions, allow: Permissions, deny: Permissions| {
            (permissions - deny) | allow
        };
        let of_role = |overwrite: &&Overwrite| overwrite.kind == ROLE_OVERWRITE;
        let mut permissions = self.base;
        if let Some(everyone) = overwrites
            .iter()
            .filter(of_role)
            .find(|overwrite| overwrite.id.get() == self.guild)
        {
            permissions = apply(permissions, everyone.allow, everyone.deny);
        }
        let (allow, deny) = overwrites
            .iter()
            .filter(of_role)
            .filter(|overwrite| self.roles.contains(&overwrite.id.get()))
            .fold(
                (Permissions::empty(), Permissions::empty()),
                |(allow, deny), overwrite| (allow | overwrite.allow, deny | overwrite.deny),
            );
        permissions = apply(permissions, allow, deny);
        if let Some(own) = overwrites
            .iter()
            .find(|overwrite| overwrite.kind == MEMBER_OVERWRITE && overwrite.id.get() == self.user)
        {
            permissions = apply(permissions, own.allow, own.deny);
        }
        permissions
    }

    /// The bot as the guild's owner, who may do anything.
    fn owning(self) -> Self {
        Self {
            base: Permissions::all(),
            ..self
        }
    }

    /// Whether the bot may post an alert in a channel with `overwrites`.
    pub(crate) fn can_post(&self, overwrites: &[Overwrite]) -> bool {
        self.in_channel(overwrites).contains(POST)
    }
}

/// The bot in `guild` as one of its members, read from Discord: its user, the guild's roles and
/// its member. The guild's owner is not read here: see [`postable`].
async fn bot_member(bot: &DiscordBot, guild: DiscordGuildId) -> Result<BotMember, BotReadError> {
    let me: CurrentUser = bot.read(&Route::GetCurrentUser).await?;
    let roles: Vec<RolePermissions> = bot
        .read(&Route::GetGuildRoles {
            guild_id: guild.get(),
        })
        .await?;
    let member: BotMemberRoles = bot
        .read(&Route::GetMember {
            guild_id: guild.get(),
            user_id: me.id.get(),
        })
        .await?;
    Ok(BotMember {
        timed_out_until: member
            .communication_disabled_until
            .map(Timestamp::as_micros),
        ..BotMember::new(
            guild.get(),
            me.id.get(),
            &roles,
            member.roles.iter().map(|role| role.get()).collect(),
        )
    })
}

/// Whether the bot may post in each of `guild`'s channels with `overwrites`, in order.
///
/// Its roles decide, unless they deny a channel: then whether the bot owns the guild is read, from
/// the guild's own answer, which a large guild can make too long to read. A bot whose ownership
/// cannot be read counts as not owning the guild: ownership only adds permissions, so the guess
/// can refuse a channel the bot could post in, never admit one it cannot.
pub(crate) async fn postable(
    bot: &DiscordBot,
    guild: DiscordGuildId,
    overwrites: &[&[Overwrite]],
) -> Result<Vec<bool>, BotReadError> {
    let member = bot_member(bot, guild).await?;
    if member.timed_out(bot.now()) {
        return Ok(vec![false; overwrites.len()]);
    }
    let by_roles: Vec<bool> = overwrites
        .iter()
        .map(|overwrites| member.can_post(overwrites))
        .collect();
    if by_roles.iter().all(|allowed| *allowed) {
        return Ok(by_roles);
    }
    let owner: Result<GuildOwner, BotReadError> = bot
        .read(&Route::GetGuild {
            guild_id: guild.get(),
            with_counts: false,
        })
        .await;
    if !matches!(owner, Ok(owner) if owner.owner_id.get() == member.user) {
        return Ok(by_roles);
    }
    let owner = member.owning();
    Ok(overwrites
        .iter()
        .map(|overwrites| owner.can_post(overwrites))
        .collect())
}

/// A role as Discord lists it.
#[derive(Deserialize)]
struct ListedRole {
    id: DiscordRoleId,
    name: String,
    mentionable: bool,
    position: i64,
}

/// The page of the bot's guilds after the guild `after`.
async fn guild_page(
    bot: &DiscordBot,
    after: Option<u64>,
) -> Result<Vec<ListedGuild>, BotReadError> {
    let route = Route::GetGuilds {
        after,
        before: None,
        limit: Some(GUILD_PAGE),
        shard: None,
    };
    bot.read(&route).await
}

/// Every guild the bot is in, ascending by id.
///
/// # Errors
///
/// [`BotReadError::TooMany`] when the bot is in more than [`MAX_GUILDS`]: a cut list would leave
/// the rest unclaimed and unlisted, as if the bot were not in them.
pub(crate) async fn bot_guilds(bot: &DiscordBot) -> Result<Vec<DiscordGuild>, BotReadError> {
    let mut guilds = Vec::new();
    let mut after = None;
    let mut complete = false;
    for _ in 0..MAX_GUILD_PAGES {
        let page = guild_page(bot, after).await?;
        let full = page.len() >= usize::from(GUILD_PAGE);
        after = page.iter().map(|guild| guild.id.get()).max();
        guilds.extend(page.into_iter().map(|guild| DiscordGuild {
            id: guild.id,
            name: guild.name,
        }));
        if !full || after.is_none() {
            complete = true;
            break;
        }
    }
    // Every page read was full: one more tells a complete list from a cut one.
    if !complete && !guild_page(bot, after).await?.is_empty() {
        return Err(BotReadError::TooMany(MAX_GUILDS));
    }
    guilds.sort_unstable_by_key(|guild| guild.id);
    guilds.dedup_by_key(|guild| guild.id);
    Ok(guilds)
}

/// The bot's setup helpers over its installations: the `discord_setup` web part.
pub struct BotSetup<S> {
    installs: Arc<Installations<S>>,
    invite: Url,
}

impl<S> std::fmt::Debug for BotSetup<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BotSetup")
            .field("installs", &self.installs)
            .field("invite", &self.invite.as_str())
            .finish()
    }
}

impl<S: DiscordInstallationStore + Send + Sync> BotSetup<S> {
    /// The helpers over `installs`, inviting its bot.
    ///
    /// # Errors
    ///
    /// As [`invite_url`].
    pub fn new(installs: Arc<Installations<S>>) -> Result<Self, url::ParseError> {
        let invite = invite_url(installs.bot().application_id())?;
        Ok(Self { installs, invite })
    }

    async fn owned_guilds(&self, tenant: TenantId) -> Result<Vec<DiscordGuild>, DiscordSetupError> {
        let listed = bot_guilds(self.installs.bot()).await.map_err(unavailable)?;
        let ids: Vec<DiscordGuildId> = listed.iter().map(|guild| guild.id).collect();
        let owned = self
            .installs
            .claim(tenant, &ids)
            .await
            .map_err(unavailable)?;
        Ok(listed
            .into_iter()
            .filter(|guild| owned.binary_search(&guild.id).is_ok())
            .collect())
    }

    /// Refuses a guild `tenant` does not own before anything is asked of Discord.
    async fn admit(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> Result<(), DiscordSetupError> {
        match self.installs.admits(tenant, guild).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(DiscordSetupError::NotInstalled),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn guild_channels(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> Result<Vec<DiscordChannel>, DiscordSetupError> {
        self.admit(tenant, guild).await?;
        let route = Route::GetChannels {
            guild_id: guild.get(),
        };
        let mut listed: Vec<ListedChannel> = self
            .installs
            .bot()
            .read(&route)
            .await
            .map_err(unavailable)?;
        listed.retain(|channel| is_postable(channel.kind));
        let overwrites: Vec<&[Overwrite]> = listed
            .iter()
            .map(|channel| channel.permission_overwrites.as_deref())
            .collect::<Option<_>>()
            .ok_or(BotReadError::Unreadable)
            .map_err(unavailable)?;
        let allowed = postable(self.installs.bot(), guild, &overwrites)
            .await
            .map_err(unavailable)?;
        let mut allowed = allowed.into_iter();
        listed.retain(|_| allowed.next().unwrap_or(false));
        listed.sort_unstable_by_key(|channel| (channel.position.unwrap_or(i64::MAX), channel.id));
        Ok(listed
            .into_iter()
            .map(|channel| DiscordChannel {
                id: channel.id,
                name: channel.name.unwrap_or_default(),
            })
            .collect())
    }

    async fn guild_roles(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> Result<Vec<DiscordRole>, DiscordSetupError> {
        self.admit(tenant, guild).await?;
        let route = Route::GetGuildRoles {
            guild_id: guild.get(),
        };
        let mut listed: Vec<ListedRole> = self
            .installs
            .bot()
            .read(&route)
            .await
            .map_err(unavailable)?;
        // @everyone has the guild's id; it is never a route's mention.
        listed.retain(|role| role.mentionable && role.id.get() != guild.get());
        listed.sort_unstable_by_key(|role| (std::cmp::Reverse(role.position), role.id));
        Ok(listed
            .into_iter()
            .map(|role| DiscordRole {
                id: role.id,
                name: role.name,
            })
            .collect())
    }
}

impl<S: DiscordInstallationStore + Send + Sync> BotSetup<S> {
    async fn allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> Result<Vec<ButtonAllow>, DiscordSetupError> {
        self.admit(tenant, guild).await?;
        let store = self.installs.store();
        store
            .button_allowlist(tenant, guild)
            .await
            .map_err(unavailable)
    }

    async fn allow(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> Result<(), DiscordSetupError> {
        self.admit(tenant, guild).await?;
        let now = self.installs.now();
        match self
            .installs
            .store()
            .allow_button(tenant, guild, allow, now)
            .await
        {
            Ok(AllowOutcome::Added | AllowOutcome::AlreadyAllowed) => Ok(()),
            Ok(AllowOutcome::Full) => Err(DiscordSetupError::AllowlistFull),
            Err(StoreError::NotFound) => Err(DiscordSetupError::NotInstalled),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn disallow(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> Result<bool, DiscordSetupError> {
        self.admit(tenant, guild).await?;
        let store = self.installs.store();
        store
            .disallow_button(tenant, guild, allow)
            .await
            .map_err(unavailable)
    }
}

impl<S: DiscordInstallationStore + Send + Sync> DiscordSetup for BotSetup<S> {
    fn status(&self) -> BotStatus {
        BotStatus::Ready {
            invite_url: self.invite.clone(),
        }
    }

    fn guilds(
        &self,
        tenant: TenantId,
    ) -> BoxFuture<'_, Result<Vec<DiscordGuild>, DiscordSetupError>> {
        Box::pin(self.owned_guilds(tenant))
    }

    fn channels(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordChannel>, DiscordSetupError>> {
        Box::pin(self.guild_channels(tenant, guild))
    }

    fn mentionable_roles(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<DiscordRole>, DiscordSetupError>> {
        Box::pin(self.guild_roles(tenant, guild))
    }

    fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> BoxFuture<'_, Result<Vec<ButtonAllow>, DiscordSetupError>> {
        Box::pin(self.allowlist(tenant, guild))
    }

    fn allow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<(), DiscordSetupError>> {
        Box::pin(self.allow(tenant, guild, allow))
    }

    fn disallow_buttons(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> BoxFuture<'_, Result<bool, DiscordSetupError>> {
        Box::pin(self.disallow(tenant, guild, allow))
    }
}

/// A failed listing as the page and API see it; the cause is logged, never shown.
fn unavailable(error: impl std::fmt::Display) -> DiscordSetupError {
    tracing::warn!(%error, "a Discord setup listing failed");
    DiscordSetupError::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_invite_asks_for_view_send_and_embed_only() {
        let url = invite_url(NonZeroU64::new(123_456_789_012_345_678).unwrap()).unwrap();
        assert_eq!(
            url.as_str(),
            "https://discord.com/oauth2/authorize?client_id=123456789012345678&scope=bot&permissions=19456"
        );
    }

    const GUILD: u64 = 10;
    const BOT: u64 = 20;
    const BOT_ROLE: u64 = 30;
    const OTHER_ROLE: u64 = 31;

    fn role(id: u64, permissions: Permissions) -> RolePermissions {
        RolePermissions {
            id: Id::new(id),
            permissions,
        }
    }

    fn overwrite(id: u64, kind: u8, allow: Permissions, deny: Permissions) -> Overwrite {
        Overwrite {
            id: Id::new(id),
            kind,
            allow,
            deny,
        }
    }

    /// The bot holding `BOT_ROLE` in a guild of another owner where @everyone has `everyone` and
    /// the bot's role `own`.
    fn bot(everyone: Permissions, own: Permissions) -> BotMember {
        BotMember::new(
            GUILD,
            BOT,
            &[
                role(GUILD, everyone),
                role(BOT_ROLE, own),
                role(OTHER_ROLE, Permissions::all()),
            ],
            vec![BOT_ROLE],
        )
    }

    #[test]
    fn posting_needs_what_the_invite_asks_for() {
        assert_eq!(POST.bits(), INVITE_PERMISSIONS);
        assert_eq!(
            POST,
            Permissions::VIEW_CHANNEL | Permissions::SEND_MESSAGES | Permissions::EMBED_LINKS
        );
    }

    #[test]
    fn guild_roles_add_up_and_the_owner_or_an_administrator_may_do_anything() {
        let none = Permissions::empty();
        assert!(bot(POST, none).can_post(&[]));
        assert!(
            bot(
                Permissions::VIEW_CHANNEL,
                Permissions::SEND_MESSAGES | Permissions::EMBED_LINKS
            )
            .can_post(&[])
        );
        assert!(!bot(Permissions::VIEW_CHANNEL | Permissions::SEND_MESSAGES, none).can_post(&[]));
        assert!(
            !bot(none, none).can_post(&[]),
            "another role's permissions are not the bot's"
        );

        let deny_all = [overwrite(GUILD, ROLE_OVERWRITE, none, Permissions::all())];
        assert!(bot(none, Permissions::ADMINISTRATOR).can_post(&deny_all));
        let owner = BotMember::new(GUILD, BOT, &[role(GUILD, none)], Vec::new()).owning();
        assert!(owner.can_post(&deny_all));
    }

    #[test]
    fn overwrites_apply_everyone_then_roles_then_the_member() {
        let none = Permissions::empty();
        let send = Permissions::SEND_MESSAGES;
        let view = Permissions::VIEW_CHANNEL;
        let everyone_denies_send = overwrite(GUILD, ROLE_OVERWRITE, none, send);
        assert!(!bot(POST, none).can_post(&[everyone_denies_send]));
        // A role's allow beats @everyone's deny; a role's deny beats a guild permission.
        let role_allows_send = overwrite(BOT_ROLE, ROLE_OVERWRITE, send, none);
        assert!(bot(POST, none).can_post(&[everyone_denies_send, role_allows_send]));
        let role_denies_view = overwrite(BOT_ROLE, ROLE_OVERWRITE, none, view);
        assert!(!bot(POST, none).can_post(&[role_denies_view]));
        // Across the bot's roles an allow wins over a deny.
        let second = BotMember::new(GUILD, BOT, &[role(GUILD, POST)], vec![BOT_ROLE, OTHER_ROLE]);
        let other_allows_view = overwrite(OTHER_ROLE, ROLE_OVERWRITE, view, none);
        assert!(second.can_post(&[role_denies_view, other_allows_view]));
        // The member's own overwrite is last.
        let member_denies_send = overwrite(BOT, MEMBER_OVERWRITE, none, send);
        assert!(!bot(POST, none).can_post(&[role_allows_send, member_denies_send]));
        let member_allows_send = overwrite(BOT, MEMBER_OVERWRITE, send, none);
        assert!(bot(POST, none).can_post(&[everyone_denies_send, member_allows_send]));
        // An overwrite of another role, or of a member overwrite naming a role id, is not the bot's.
        let other_denies = overwrite(OTHER_ROLE, ROLE_OVERWRITE, none, POST);
        let role_id_as_member = overwrite(BOT_ROLE, MEMBER_OVERWRITE, none, POST);
        assert!(bot(POST, none).can_post(&[other_denies, role_id_as_member]));
    }

    #[test]
    fn a_timeout_holds_until_it_ends_and_never_holds_an_administrator() {
        let timed_out = BotMember {
            timed_out_until: Some(10_000_000),
            ..bot(POST, Permissions::empty())
        };
        assert!(timed_out.timed_out(UtcMillis::from_millis(9_999)));
        assert!(!timed_out.timed_out(UtcMillis::from_millis(10_000)));
        let administrator = BotMember {
            timed_out_until: Some(10_000_000),
            ..bot(Permissions::empty(), Permissions::ADMINISTRATOR)
        };
        assert!(!administrator.timed_out(UtcMillis::UNIX_EPOCH));
    }
}
