//! Who may press a button: a member of a guild the tenant owns, with Manage Guild ("Manage
//! Server" in Discord's app) in the channel, or named by the guild's button allowlist, by a role
//! they hold or as themselves (A §7.4, milestone 2).
//!
//! The authority comes first from the member permissions Discord computes for the interaction,
//! overwrites included. Administrator counts as Manage Guild, as Discord grants an administrator
//! every permission. A member without either is checked against the allowlist the tenant's Owner
//! keeps for that guild (U19b), with the roles Discord sends for the member: an allowlist of
//! another guild or another tenant never counts. A guild the tenant does not own, or an
//! interaction outside a guild, has no principal at all: the gateway ignores it.

use polyzing_core::ids::TenantId;
use polyzing_core::seams::{ButtonAllow, DiscordGuildId, DiscordRoleId};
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
    /// A role the member holds that the guild's button allowlist names.
    AllowedRole(DiscordRoleId),
    /// The member, named by the guild's button allowlist.
    AllowedUser,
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

/// The authority the guild's button `allowlist` gives `user`, holding `roles`: the user named,
/// else the first role of the list they hold.
#[must_use]
pub fn allowed(
    allowlist: &[ButtonAllow],
    user: Id<UserMarker>,
    roles: &[DiscordRoleId],
) -> Authority {
    if allowlist.contains(&ButtonAllow::User(user)) {
        return Authority::Granted(Grant::AllowedUser);
    }
    allowlist
        .iter()
        .find_map(|allow| match allow {
            ButtonAllow::Role(role) if roles.contains(role) => Some(*role),
            ButtonAllow::Role(_) | ButtonAllow::User(_) => None,
        })
        .map_or(Authority::Refused, |role| {
            Authority::Granted(Grant::AllowedRole(role))
        })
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
    /// known member, or from a guild the tenant does not own. The guild's allowlist is read only
    /// for a member without Manage Guild.
    ///
    /// # Errors
    ///
    /// The store's error, when ownership or the allowlist cannot be read now.
    pub async fn principal(&self, interaction: &Interaction) -> StoreResult<Option<Principal>> {
        let (Some(guild), Some(user)) = (interaction.guild(), interaction.user()) else {
            return Ok(None);
        };
        if !self.store.owns_guild(self.tenant, guild).await? {
            return Ok(None);
        }
        let authority = match authority(interaction.permissions()) {
            Authority::Refused => {
                let allowlist = self.store.button_allowlist(self.tenant, guild).await?;
                allowed(&allowlist, user, interaction.roles())
            }
            granted @ Authority::Granted(_) => granted,
        };
        Ok(Some(Principal {
            tenant: self.tenant,
            guild,
            user,
            authority,
        }))
    }
}
