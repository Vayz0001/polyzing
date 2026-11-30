-- U09: users, sessions, connector sources, API keys and the audit log (A §8.3, §9, §10.2).

-- Every table belongs to a tenant and goes with it. Ids are the 16 bytes of a UUID, times are
-- Unix milliseconds. A row names its parent together with its own tenant_id, so it can only
-- ever point at a row of the same tenant.

-- A user belongs to one tenant; (tenant_id, id) is what other tables reference.
-- credential_revision goes up with every password change; a session is created only at the
-- user's current revision, so a login that checked the old password mints nothing afterwards.
CREATE TABLE users (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    credential_revision INTEGER NOT NULL DEFAULT 0 CHECK (credential_revision >= 0),
    created_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id)
) STRICT;

-- How a user proves who they are. v1 has the local password, whose credential is an argon2id
-- PHC string; updated_at is when it was last set.
CREATE TABLE user_identities (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id BLOB NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('local_password')),
    credential TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, user_id, provider),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
) STRICT;

-- A user's role in its tenant. A tenant has at most one Owner.
CREATE TABLE memberships (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id BLOB NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, user_id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE UNIQUE INDEX memberships_one_owner ON memberships (tenant_id) WHERE role = 'owner';

-- Server-side sessions, found by the SHA-256 of their token (A §9). A session is live while
-- both expiries are in the future. A touch moves idle_expires_at to now + idle_timeout_ms,
-- never past absolute_expires_at.
CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id BLOB NOT NULL,
    csrf_token BLOB NOT NULL CHECK (length(csrf_token) = 32),
    created_at INTEGER NOT NULL,
    idle_timeout_ms INTEGER NOT NULL CHECK (idle_timeout_ms >= 0),
    idle_expires_at INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    CHECK (idle_expires_at <= absolute_expires_at),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX sessions_by_user ON sessions (tenant_id, user_id);

-- Connector sources. A name is unique within its tenant.
CREATE TABLE sources (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'paused')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
) STRICT;

-- API keys (A §8.3), found by their 10-byte key id. hmac is HMAC-SHA256(pepper, secret); the
-- secret is never stored. scopes holds the scope names separated by single spaces. A key has a
-- source exactly when it may write events, and goes with its source.
CREATE TABLE api_keys (
    key_id BLOB PRIMARY KEY CHECK (length(key_id) = 10),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    hmac BLOB NOT NULL CHECK (length(hmac) = 32),
    scopes TEXT NOT NULL CHECK (scopes <> ''),
    source_id BLOB,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER,
    last_used_at INTEGER,
    CHECK ((source_id IS NOT NULL) = (instr(' ' || scopes || ' ', ' events:write ') > 0)),
    FOREIGN KEY (tenant_id, source_id) REFERENCES sources (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX api_keys_by_tenant ON api_keys (tenant_id, created_at);
CREATE INDEX api_keys_by_source ON api_keys (tenant_id, source_id);

-- The audit log (A §10.2; kept 365 days). Actors and targets are kept by id, without a
-- reference, so an entry outlives what it names.
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY,
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    actor_kind TEXT NOT NULL
        CHECK (actor_kind IN ('user', 'api_key', 'system', 'unauthenticated')),
    actor_id BLOB,
    action TEXT NOT NULL,
    target_kind TEXT CHECK (target_kind IN ('user', 'source', 'api_key')),
    target_id BLOB,
    CHECK ((actor_kind IN ('system', 'unauthenticated')) = (actor_id IS NULL)),
    CHECK ((target_kind IS NULL) = (target_id IS NULL))
) STRICT;

CREATE INDEX audit_log_by_tenant ON audit_log (tenant_id, at, id);
