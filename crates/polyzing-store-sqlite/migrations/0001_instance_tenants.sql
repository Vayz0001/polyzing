-- U06b: the instance and its tenants (A §10.2, §11).

-- Tenants own every user row; their tables reference tenants(id) ON DELETE CASCADE.
-- Ids are the 16 bytes of a UUID. config_revision starts at 0 and is bumped by every save that
-- changes what rules compile from (A §6.3).
CREATE TABLE tenants (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
    config_revision INTEGER NOT NULL DEFAULT 0 CHECK (config_revision >= 0),
    created_at INTEGER NOT NULL
) STRICT;

-- One row, written on first boot: which tenant self-host serves. Restricting the reference keeps
-- the default tenant from being deleted.
CREATE TABLE instance (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    default_tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    created_at INTEGER NOT NULL
) STRICT;
