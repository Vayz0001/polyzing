//! Discord bot installations and guild admission per tenant (A §7.4).
//!
//! A guild (a Discord server) the bot is in belongs to at most one tenant: its installation. The
//! bot's listings and `discord_bot_channel` destinations admit only the tenant's own guilds, so a
//! tenant never sees or targets another tenant's guild. Self-host claims every guild the bot is in
//! for its one tenant (`polyzing_discord::installations`); a guild another tenant owns stays
//! theirs, and a claim never moves it.

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::DiscordGuildId;

use crate::error::StoreResult;

/// Guild installations per tenant. Every method reads or writes only `tenant`'s rows, except that
/// a claim skips a guild another tenant owns.
pub trait DiscordInstallationStore {
    /// Claims each of `guilds` that no tenant owns yet for `tenant`, installed at `now`; a guild
    /// some tenant owns already, `tenant` included, is left as it is. Returns the guilds of
    /// `guilds` that `tenant` owns afterwards, ascending, each once.
    fn claim_guilds(
        &self,
        tenant: TenantId,
        guilds: &[DiscordGuildId],
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<Vec<DiscordGuildId>>> + Send;

    /// Every guild `tenant` owns, ascending.
    fn installed_guilds(
        &self,
        tenant: TenantId,
    ) -> impl Future<Output = StoreResult<Vec<DiscordGuildId>>> + Send;

    /// Whether `tenant` owns `guild`: the admission of a `discord_bot_channel` destination and of
    /// a guild's listings. A guild another tenant owns answers `false`, as an unknown one does.
    fn owns_guild(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}
