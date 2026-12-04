//! Who may press a button: a member of a guild the tenant owns, with Manage Guild ("Manage
//! Server" in Discord's app) in the channel (A §7.4, milestone 2).
//!
//! The authority comes from the member permissions Discord computes for the interaction, overwrites
//! included. Administrator counts as Manage Guild, as Discord grants an administrator every
//! permission. A guild the tenant does not own, or an interaction outside a guild, has no
//! principal at all: the gateway ignores it.
//!
//! "A configured role" (A §7.4) waits for an owner decision: a role source would add a [`Grant`]
//! here, computed in [`Authorizer::principal`], so the button handler does not change.

use polyzing_core::ids::TenantId;
use polyzing_core::seams::DiscordGuildId;
use polyzing_store::discord::DiscordInstallationStore;
use polyzing_store::error::StoreResult;
use twilight_model::guild::Permissions;
use twilight_model::id::Id;
use twilight_model::id::marker::UserMarker;

use crate::buttons::Interaction;

/// Why a member may act.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Grant {
    /// Manage Guild, or Administrator, in the channel.
    ManageGuild,
}

/// What a member may do with PolyZing's buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Authority {
    /// May press them, for this reason.
    Granted(Grant),
    /// May not: the press gets a refusal only the member sees.
    Refused,
}

/// Who pressed: a member of a guild `tenant` owns, and what they may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Principal {
    /// The tenant that owns the guild.
    pub tenant: TenantId,
    /// The guild.
    pub guild: DiscordGuildId,
    /// The member.
    pub user: Id<UserMarker>,
    /// What they may do.
    pub authority: Authority,
}

/// The authority of a member with `permissions` in the channel; none known is none granted.
#[must_use]
pub fn authority(permissions: Option<Permissions>) -> Authority {
    let granting = Permissions::MANAGE_GUILD | Permissions::ADMINISTRATOR;
    if permissions.is_some_and(|permissions| permissions.intersects(granting)) {
        Authority::Granted(Grant::ManageGuild)
    } else {
        Authority::Refused
    }
}

/// Finds the principal of an interaction for one tenant: the self-host tenant, which owns every
/// guild the bot is in that no other tenant claimed.
#[derive(Debug)]
pub struct Authorizer<S> {
    store: S,
    tenant: TenantId,
}

impl<S: DiscordInstallationStore + Sync> Authorizer<S> {
    /// An authorizer admitting the guilds `tenant` owns in `store`.
    #[must_use]
    pub const fn new(store: S, tenant: TenantId) -> Self {
        Self { store, tenant }
    }

    /// The principal of `interaction`, or `None` when it comes from outside a guild, from no
    /// known member, or from a guild the tenant does not own.
    ///
    /// # Errors
    ///
    /// The store's error, when ownership cannot be read now.
    pub async fn principal(&self, interaction: &Interaction) -> StoreResult<Option<Principal>> {
        let (Some(guild), Some(user)) = (interaction.guild(), interaction.user()) else {
            return Ok(None);
        };
        if !self.store.owns_guild(self.tenant, guild).await? {
            return Ok(None);
        }
        Ok(Some(Principal {
            tenant: self.tenant,
            guild,
            user,
            authority: authority(interaction.permissions()),
        }))
    }
}
