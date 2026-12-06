-- U19b: the roles and users who, besides the members with Manage Server, may press PolyZing's
-- message buttons in an installed guild (A §7.4).

-- A row goes with its guild's installation and with its tenant. It is written only in the
-- transaction that checks the tenant owns the guild, and a guild never changes owner, so its
-- tenant is the installation's. Ids are Discord snowflakes, positive and within 63 bits, as
-- discord_installations stores them.
CREATE TABLE discord_button_allows (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    guild_id INTEGER NOT NULL REFERENCES discord_installations (guild_id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('role', 'user')),
    discord_id INTEGER NOT NULL CHECK (discord_id > 0),
    added_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, guild_id, kind, discord_id)
) STRICT;

CREATE INDEX discord_button_allows_guild ON discord_button_allows (guild_id);
