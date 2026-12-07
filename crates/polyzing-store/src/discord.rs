//! Discord bot installations and guild admission per tenant (A §7.4).
//!
//! A guild (a Discord server) the bot is in belongs to at most one tenant: its installation. The
//! bot's listings and `discord_bot_channel` destinations admit only the tenant's own guilds, so a
//! tenant never sees or targets another tenant's guild. Self-host claims every guild the bot is in
//! for its one tenant (`polyzing_discord::installations`); a guild another tenant owns stays
//! theirs, and a claim never moves it.
//!
//! Each installed guild has a button allowlist: roles and users who, besides the members with
//! Manage Server, may press PolyZing's message buttons there (U19b). It belongs to the
//! installation and goes with it, and with its tenant.

use std::future::Future;

use polyzing_core::clock::UtcMillis;
use polyzing_core::ids::TenantId;
use polyzing_core::seams::{ButtonAllow, DiscordGuildId};

use crate::error::StoreResult;

/// What adding a role or user to a guild's button allowlist did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AllowOutcome {
    /// It is on the list now.
    Added,
    /// It was on the list already; nothing changed.
    AlreadyAllowed,
    /// The list holds `polyzing_core::seams::MAX_BUTTON_ALLOWS` already; nothing changed.
    Full,
}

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

    /// The button allowlist of `guild` in `tenant`, roles first, each ascending; empty for a
    /// guild `tenant` does not own.
    fn button_allowlist(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
    ) -> impl Future<Output = StoreResult<Vec<ButtonAllow>>> + Send;

    /// Adds `allow` to the button allowlist of `guild` at `now`, unless it is on it already or
    /// the list is full.
    ///
    /// # Errors
    ///
    /// [`crate::error::StoreError::NotFound`] when `tenant` does not own `guild`.
    fn allow_button(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
        now: UtcMillis,
    ) -> impl Future<Output = StoreResult<AllowOutcome>> + Send;

    /// Removes `allow` from the button allowlist of `guild`; `false` when it was not on it.
    fn disallow_button(
        &self,
        tenant: TenantId,
        guild: DiscordGuildId,
        allow: ButtonAllow,
    ) -> impl Future<Output = StoreResult<bool>> + Send;
}
