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
//! A listing's answer is read up to the Discord client's body limit (64 KiB); a guild with so many
//! channels or roles that the answer is cut answers `Unavailable`. Guilds are read 50 a page, at
//! most 1,000 in all: a bot in more answers `Unavailable` and claims nothing, never a part of them.

use std::num::NonZeroU64;
use std::sync::Arc;

use futures_util::future::BoxFuture;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{
    BotStatus, DiscordChannel, DiscordChannelId, DiscordGuild, DiscordGuildId, DiscordRole,
    DiscordRoleId, DiscordSetup, DiscordSetupError,
};
use polyzing_store::discord::DiscordInstallationStore;
use serde::Deserialize;
use twilight_http::routing::Route;
use url::Url;

use crate::installations::Installations;
use crate::sender::{BotReadError, DiscordBot};

/// The invite's permissions: View Channel (1 << 10), Send Messages (1 << 11) and Embed Links
/// (1 << 14).
pub const INVITE_PERMISSIONS: u64 = (1 << 10) | (1 << 11) | (1 << 14);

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
}
