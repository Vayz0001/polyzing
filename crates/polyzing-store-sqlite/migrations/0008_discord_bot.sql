-- U17b: the Discord guilds the bot is in, each owned by at most one tenant (A §7.4).

-- A guild id is Discord's snowflake, positive and within 63 bits. The primary key makes the first
-- claim win: a later claim by another tenant leaves the row as it is.
CREATE TABLE discord_installations (
    guild_id INTEGER PRIMARY KEY CHECK (guild_id > 0),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    installed_at INTEGER NOT NULL
) STRICT;

CREATE INDEX discord_installations_tenant ON discord_installations (tenant_id, guild_id);
