-- F5: audit entries can target a destination (A §10.2).
--
-- SQLite cannot change a CHECK constraint in place, so audit_log is rebuilt with 'destination'
-- added to its target kinds: every row is copied with its id, then the index is made again.
-- Nothing references audit_log, so dropping the old table breaks no foreign key.

CREATE TABLE audit_log_new (
    id INTEGER PRIMARY KEY,
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    at INTEGER NOT NULL,
    actor_kind TEXT NOT NULL
        CHECK (actor_kind IN ('user', 'api_key', 'system', 'unauthenticated')),
    actor_id BLOB,
    action TEXT NOT NULL,
    target_kind TEXT CHECK (target_kind IN ('user', 'source', 'api_key', 'destination')),
    target_id BLOB,
    CHECK ((actor_kind IN ('system', 'unauthenticated')) = (actor_id IS NULL)),
    CHECK ((target_kind IS NULL) = (target_id IS NULL))
) STRICT;

INSERT INTO audit_log_new (id, tenant_id, at, actor_kind, actor_id, action, target_kind, target_id)
SELECT id, tenant_id, at, actor_kind, actor_id, action, target_kind, target_id FROM audit_log;

DROP TABLE audit_log;

ALTER TABLE audit_log_new RENAME TO audit_log;

CREATE INDEX audit_log_by_tenant ON audit_log (tenant_id, at, id);
