-- U08: events, alerts, the delivery outbox, digests, usage, seen public facts and retention marks
-- (A §3.7, §6.7, §7.2, §7.7, §10.2, §11).
--
-- Ids are the 16 bytes of a UUID, content hashes 32 bytes of SHA-256, times Unix milliseconds.
-- Destinations, rules and sources come in later migrations, so their ids are not foreign keys.
-- Every `seq` is handed out by the writer in commit order; store.rs reads the highest one back from
-- events.seq, alert_transitions.seq and retention_marks.pruned_through_seq on open.

-- A tenant's connector and system events. A client dedup key is unique per tenant and source
-- while the event is retained; an event sent without one has no key here.
CREATE TABLE events (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    seq INTEGER NOT NULL UNIQUE CHECK (seq > 0),
    source_id BLOB CHECK (source_id IS NULL OR length(source_id) = 16),
    dedup_key TEXT CHECK (dedup_key IS NULL OR source_id IS NOT NULL),
    fact_key TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'error', 'critical')),
    occurred_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
    UNIQUE (tenant_id, source_id, dedup_key)
) STRICT;

CREATE INDEX events_tenant_seq ON events (tenant_id, seq);
CREATE INDEX events_tenant_occurred ON events (tenant_id, occurred_at, seq);

-- Public facts kept because an alert references them or a followed wallet is involved; global.
CREATE TABLE public_events (
    fact_key TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 65535),
    id BLOB NOT NULL UNIQUE CHECK (length(id) = 16),
    kind TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
    PRIMARY KEY (fact_key, revision)
) STRICT;

-- One alert per tenant, rule and fact. The row keeps the fact revision, content hash, finality
-- and severity of its latest transition, and that transition's number and seq.
CREATE TABLE alerts (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    rule_id BLOB NOT NULL CHECK (length(rule_id) = 16),
    rule_version INTEGER NOT NULL CHECK (rule_version >= 1),
    fact_key TEXT NOT NULL,
    fact_revision INTEGER NOT NULL CHECK (fact_revision BETWEEN 0 AND 65535),
    content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
    finality TEXT NOT NULL CHECK (finality IN ('pending', 'provisional', 'final', 'not_applicable')),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'error', 'critical')),
    state TEXT NOT NULL CHECK (state IN ('open', 'cleared', 'retracted')),
    origin TEXT NOT NULL CHECK (origin IN ('rule', 'test', 'flood_trip')),
    flood_destination_id BLOB CHECK (flood_destination_id IS NULL OR length(flood_destination_id) = 16),
    flood_latched INTEGER CHECK (flood_latched IN (0, 1)),
    created_at INTEGER NOT NULL,
    acknowledged_at INTEGER,
    last_n INTEGER NOT NULL CHECK (last_n >= 1),
    last_seq INTEGER NOT NULL CHECK (last_seq > 0),
    UNIQUE (tenant_id, rule_id, fact_key),
    CHECK ((origin = 'flood_trip') = (flood_destination_id IS NOT NULL)),
    CHECK ((origin = 'flood_trip') = (flood_latched IS NOT NULL))
) STRICT;

CREATE INDEX alerts_fact_key ON alerts (fact_key);
CREATE INDEX alerts_tenant_last_seq ON alerts (tenant_id, last_seq);
CREATE INDEX alerts_flood_trips ON alerts (created_at) WHERE origin = 'flood_trip';
CREATE INDEX alerts_open_signals ON alerts (id) WHERE state = 'open' AND substr(fact_key, 1, 4) = 'sig:';

-- Transition n of an alert; n = 1 is always the firing.
CREATE TABLE alert_transitions (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    alert_id BLOB NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    n INTEGER NOT NULL CHECK (n >= 1),
    kind TEXT NOT NULL CHECK (kind IN ('fired', 'updated', 'cleared', 'retracted')),
    seq INTEGER NOT NULL UNIQUE CHECK (seq > 0),
    at INTEGER NOT NULL,
    rule_version INTEGER NOT NULL CHECK (rule_version >= 1),
    severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'error', 'critical')),
    facts_json TEXT NOT NULL,
    corrects BLOB CHECK (corrects IS NULL OR length(corrects) = 16),
    -- The events or public_events row the transition reflects, for include_event.
    event_id BLOB CHECK (event_id IS NULL OR length(event_id) = 16),
    UNIQUE (alert_id, n),
    CHECK ((n = 1) = (kind = 'fired'))
) STRICT;

CREATE INDEX alert_transitions_tenant_seq ON alert_transitions (tenant_id, seq);

-- A digest window of one destination. Open while closed_at is NULL; closing it freezes its
-- members, names the one delivery row that sends them, and records the destination's next window
-- (next_id, next_closes_at), which takes members that arrive for this window after it closed.
CREATE TABLE digests (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    closes_at INTEGER NOT NULL,
    closed_at INTEGER,
    delivery_id BLOB CHECK (delivery_id IS NULL OR closed_at IS NOT NULL),
    next_id BLOB CHECK (next_id IS NULL OR length(next_id) = 16),
    next_closes_at INTEGER,
    CHECK ((closed_at IS NULL) = (next_id IS NULL)),
    CHECK ((next_id IS NULL) = (next_closes_at IS NULL))
) STRICT;

CREATE INDEX digests_open ON digests (closes_at) WHERE closed_at IS NULL;

-- The outbox: one row per transition and destination, with the route outcome and the render
-- inputs fixed at commit, or one row per closed digest window (transition_id NULL). A digested
-- transition row is a member of the window digest_id names. priority 0 is claimed first.
-- destination_generation is the destination config the row may be sent to; skipped_generation is
-- the newer one an actor saw when it skipped the row as destination_changed.
CREATE TABLE deliveries (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    destination_kind TEXT NOT NULL
        CHECK (destination_kind IN ('webhook', 'discord_webhook', 'discord_bot_channel')),
    destination_generation INTEGER NOT NULL CHECK (destination_generation >= 0),
    skipped_generation INTEGER CHECK (skipped_generation >= 0),
    transition_id BLOB REFERENCES alert_transitions (id) ON DELETE CASCADE,
    alert_id BLOB REFERENCES alerts (id) ON DELETE CASCADE,
    transition_n INTEGER CHECK (transition_n >= 1),
    digest_id BLOB REFERENCES digests (id),
    seq INTEGER NOT NULL CHECK (seq > 0),
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 3),
    status TEXT NOT NULL CHECK (status IN ('filtered', 'skipped', 'held', 'muted', 'quiet_skipped',
        'digested', 'pending', 'leased', 'retrying', 'sent', 'failed', 'expired')),
    reason TEXT,
    notify TEXT CHECK (notify IN ('push', 'silent')),
    render_spec TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at INTEGER NOT NULL,
    next_attempt_at INTEGER,
    last_attempt_at INTEGER,
    lease_until INTEGER,
    claim_token BLOB CHECK (claim_token IS NULL OR length(claim_token) = 16),
    external_id TEXT,
    UNIQUE (transition_id, destination_id),
    CHECK ((transition_id IS NULL) = (alert_id IS NULL)),
    CHECK ((transition_id IS NULL) = (transition_n IS NULL)),
    CHECK (transition_id IS NOT NULL OR digest_id IS NOT NULL),
    CHECK ((status = 'digested') = (transition_id IS NOT NULL AND digest_id IS NOT NULL)),
    CHECK ((status = 'leased') = (claim_token IS NOT NULL)),
    CHECK ((status = 'leased') = (lease_until IS NOT NULL)),
    CHECK ((status IN ('pending', 'retrying')) = (next_attempt_at IS NOT NULL)),
    CHECK ((skipped_generation IS NOT NULL)
        = (status = 'skipped' AND coalesce(reason, '') = 'destination_changed'))
) STRICT;

CREATE INDEX deliveries_claim ON deliveries (tenant_id, destination_id, status, next_attempt_at);
CREATE INDEX deliveries_alert ON deliveries (alert_id, destination_id, transition_n);
CREATE INDEX deliveries_digest ON deliveries (digest_id) WHERE digest_id IS NOT NULL;
CREATE INDEX deliveries_leased ON deliveries (lease_until) WHERE status = 'leased';

-- Usage per tenant, UTC day (days since the Unix epoch) and metric: flows are summed, gauges keep
-- the day's largest sample.
CREATE TABLE usage_daily (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    day INTEGER NOT NULL,
    metric TEXT NOT NULL,
    value INTEGER NOT NULL CHECK (value >= 0),
    PRIMARY KEY (tenant_id, day, metric)
) STRICT;

-- Every public fact seen in the last 2 h, fired or not: replays are no-ops and revisions and
-- reorgs are detected (A §6.7). seen_at is the latest write; the pruner removes rows older than
-- 2 h, and lookups ignore them before it does.
CREATE TABLE seen_facts (
    fact_key TEXT PRIMARY KEY,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 65535),
    content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
    block_number INTEGER CHECK (block_number >= 0),
    block_hash BLOB CHECK (block_hash IS NULL OR (length(block_hash) = 32 AND block_number IS NOT NULL)),
    retracted INTEGER NOT NULL CHECK (retracted IN (0, 1)),
    seen_at INTEGER NOT NULL
) STRICT;

CREATE INDEX seen_facts_block ON seen_facts (block_number) WHERE block_number IS NOT NULL;
CREATE INDEX seen_facts_seen_at ON seen_facts (seen_at);

-- The highest seq the pruner has removed per tenant and stream; a cursor below it gets a gap.
CREATE TABLE retention_marks (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    topic TEXT NOT NULL CHECK (topic IN ('alerts', 'events')),
    pruned_through_seq INTEGER NOT NULL CHECK (pruned_through_seq >= 0),
    PRIMARY KEY (tenant_id, topic)
) STRICT;
