-- U12: rules, lists, destinations, mutes, schedules and the tenant settings columns
-- (A §6.1, §6.3, §6.6, §7, §10.2).
--
-- Ids are the 16 bytes of a UUID, times Unix milliseconds. Rule bodies, mute subjects, schedules,
-- formats and allowed mentions are their serde JSON. A table that a tenant's other rows point at
-- has UNIQUE (tenant_id, id), so a composite foreign key also checks that the row is the same
-- tenant's. Foreign keys to config rows a rule or setting still uses stay NO ACTION, which refuses
-- the delete at the end of its statement, so deleting a whole tenant still cascades.

CREATE TABLE schedules (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    name TEXT NOT NULL,
    schedule_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id)
) STRICT;

CREATE INDEX schedules_tenant ON schedules (tenant_id, created_at);

-- config_enc is sealed by the caller with SecretCipher; target_hash is SHA-256 of what the
-- destination sends to, so the row holds no URL, and a new target bumps config_generation.
CREATE TABLE destinations (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('webhook', 'discord_webhook', 'discord_bot_channel')),
    class TEXT NOT NULL CHECK (class IN ('human', 'machine')),
    name TEXT NOT NULL,
    auto_route INTEGER NOT NULL CHECK (auto_route IN (0, 1)),
    config_enc BLOB NOT NULL,
    target_hash BLOB NOT NULL CHECK (length(target_hash) = 32),
    config_generation INTEGER NOT NULL CHECK (config_generation >= 1),
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'suspended')),
    status_reason TEXT,
    mentions_json TEXT NOT NULL,
    digest_every_ms INTEGER CHECK (digest_every_ms BETWEEN 300000 AND 86400000),
    digest_max_items INTEGER CHECK (digest_max_items >= 1),
    default_format_json TEXT,
    quiet_schedule_id BLOB,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, quiet_schedule_id) REFERENCES schedules (tenant_id, id)
) STRICT;

CREATE INDEX destinations_tenant ON destinations (tenant_id, created_at);
CREATE INDEX destinations_schedule ON destinations (tenant_id, quiet_schedule_id);

-- Where system alerts go (A §7.3) and the quiet hours of destinations without their own (A §7.7).
-- Both must be the tenant's own, which the store checks; deleting the ops destination clears it.
ALTER TABLE tenants ADD COLUMN ops_destination_id BLOB
    REFERENCES destinations (id) ON DELETE SET NULL;
ALTER TABLE tenants ADD COLUMN default_quiet_schedule_id BLOB REFERENCES schedules (id);

CREATE INDEX tenants_ops_destination ON tenants (ops_destination_id);
CREATE INDEX tenants_default_quiet_schedule ON tenants (default_quiet_schedule_id);

CREATE TABLE lists (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('wallets', 'markets', 'tokens', 'tags')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (tenant_id, id)
) STRICT;

CREATE INDEX lists_tenant ON lists (tenant_id, created_at);

-- item is the member's text form (0x wallet, 0x condition, decimal token, tag); position keeps
-- the order members were first added in.
CREATE TABLE list_members (
    tenant_id BLOB NOT NULL,
    list_id BLOB NOT NULL,
    item TEXT NOT NULL,
    label TEXT,
    position INTEGER NOT NULL,
    PRIMARY KEY (list_id, item),
    FOREIGN KEY (tenant_id, list_id) REFERENCES lists (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX list_members_tenant ON list_members (tenant_id, list_id, position);

-- built_in marks the tenant's one system rule (A §7.3). current_version names a rule_versions row.
-- Deleting a rule sets deleted_at and deletes its live config (state, lists, suppressions,
-- counters) but keeps the row and its versions: retrying deliveries render from
-- (rule_id, rule_version) for up to 24 h after commit (A §7.2, §7.3).
CREATE TABLE rules (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'shadow', 'suspended')),
    status_reason TEXT,
    built_in INTEGER NOT NULL CHECK (built_in IN (0, 1)),
    current_version INTEGER NOT NULL CHECK (current_version >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER CHECK (deleted_at IS NULL OR built_in = 0),
    UNIQUE (tenant_id, id)
) STRICT;

CREATE INDEX rules_tenant ON rules (tenant_id, created_at) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX rules_one_system_rule ON rules (tenant_id) WHERE built_in = 1;

-- Immutable versions (A §6.6): only activated_at may change, once, from NULL. any_subject counts
-- against Limits.any_rules; trigger_kind finds the detector rules for the detector limits.
CREATE TABLE rule_versions (
    tenant_id BLOB NOT NULL,
    rule_id BLOB NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    state_generation INTEGER NOT NULL CHECK (state_generation >= 1),
    body_json TEXT NOT NULL,
    trigger_kind TEXT NOT NULL,
    any_subject INTEGER NOT NULL CHECK (any_subject IN (0, 1)),
    saved_at INTEGER NOT NULL,
    activated_at INTEGER,
    PRIMARY KEY (rule_id, version),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES rules (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX rule_versions_tenant ON rule_versions (tenant_id, rule_id);

CREATE TRIGGER rule_versions_are_immutable BEFORE UPDATE ON rule_versions
WHEN NEW.tenant_id IS NOT OLD.tenant_id
    OR NEW.rule_id IS NOT OLD.rule_id
    OR NEW.version IS NOT OLD.version
    OR NEW.state_generation IS NOT OLD.state_generation
    OR NEW.body_json IS NOT OLD.body_json
    OR NEW.trigger_kind IS NOT OLD.trigger_kind
    OR NEW.any_subject IS NOT OLD.any_subject
    OR NEW.saved_at IS NOT OLD.saved_at
    OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS NOT OLD.activated_at)
BEGIN
    SELECT RAISE(ABORT, 'rule versions are immutable');
END;

-- The lists each rule's current version selects, so a list in use cannot be deleted.
CREATE TABLE rule_lists (
    tenant_id BLOB NOT NULL,
    rule_id BLOB NOT NULL,
    list_id BLOB NOT NULL,
    PRIMARY KEY (rule_id, list_id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES rules (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, list_id) REFERENCES lists (tenant_id, id)
) STRICT;

CREATE INDEX rule_lists_list ON rule_lists (tenant_id, list_id);

-- Frequency state per rule, state generation and cooldown group; group_key '' is the rule's own
-- entry (a group key is never empty). Pruned once expired unless it holds an open alert.
CREATE TABLE rule_state (
    tenant_id BLOB NOT NULL,
    rule_id BLOB NOT NULL,
    state_generation INTEGER NOT NULL CHECK (state_generation >= 1),
    group_key TEXT NOT NULL,
    fires INTEGER NOT NULL CHECK (fires >= 0),
    last_fired_at INTEGER NOT NULL,
    expires_at INTEGER,
    open_alert INTEGER NOT NULL CHECK (open_alert IN (0, 1)),
    PRIMARY KEY (rule_id, state_generation, group_key),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES rules (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX rule_state_tenant ON rule_state (tenant_id, rule_id, state_generation);
CREATE INDEX rule_state_expiry ON rule_state (expires_at) WHERE open_alert = 0;

-- Daily counts per rule; day is days since the Unix epoch, UTC (A §7.8).
CREATE TABLE rule_counters (
    tenant_id BLOB NOT NULL,
    rule_id BLOB NOT NULL,
    day INTEGER NOT NULL,
    matches INTEGER NOT NULL CHECK (matches >= 0),
    fires INTEGER NOT NULL CHECK (fires >= 0),
    suppressions INTEGER NOT NULL CHECK (suppressions >= 0),
    PRIMARY KEY (rule_id, day),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES rules (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX rule_counters_tenant ON rule_counters (tenant_id, rule_id, day);

-- Stopped fires, the newest 1,000 per rule (A §7.8); id grows in commit order.
CREATE TABLE suppressions (
    tenant_id BLOB NOT NULL,
    id INTEGER PRIMARY KEY,
    rule_id BLOB NOT NULL,
    rule_version INTEGER NOT NULL CHECK (rule_version >= 1),
    fact_key TEXT NOT NULL,
    reason TEXT NOT NULL
        CHECK (reason IN ('expired', 'max_age', 'unknown', 'shadow', 'once', 'max_fires', 'cooldown')),
    at INTEGER NOT NULL,
    FOREIGN KEY (tenant_id, rule_id) REFERENCES rules (tenant_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX suppressions_rule ON suppressions (rule_id, id);
CREATE INDEX suppressions_fact ON suppressions (rule_id, fact_key);
CREATE INDEX suppressions_tenant ON suppressions (tenant_id, rule_id);
CREATE INDEX suppressions_at ON suppressions (at);

-- A mute targets every Human route (target_destination_id NULL) or one destination of the
-- tenant, and goes with that destination.
CREATE TABLE mutes (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    subject_json TEXT NOT NULL,
    target_destination_id BLOB,
    spare_at TEXT NOT NULL CHECK (spare_at IN ('info', 'warn', 'error', 'critical')),
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (tenant_id, target_destination_id) REFERENCES destinations (tenant_id, id)
        ON DELETE CASCADE
) STRICT;

CREATE INDEX mutes_tenant ON mutes (tenant_id, id);
CREATE INDEX mutes_destination ON mutes (tenant_id, target_destination_id);
