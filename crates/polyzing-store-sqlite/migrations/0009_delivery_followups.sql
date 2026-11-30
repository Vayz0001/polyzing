-- U08b: delivery follow-ups to migration 0002 (A §7.2, §7.3).
--
-- Ids are the 16 bytes of a UUID, times Unix milliseconds.

-- When /replay last re-queued a skipped row: max_delivery_delay counts from it when set, and from
-- created_at otherwise, so a replayed row is sent, not expired at once.
ALTER TABLE deliveries ADD COLUMN replayed_at INTEGER;

-- When a request for the row was last sent under its current claim: every claim clears it, so an
-- outcome counts toward the failure streak only for a request its own claim sent.
ALTER TABLE deliveries ADD COLUMN claim_sent_at INTEGER;

-- Each webhook destination's failure streak at the config generation it had when an attempt
-- outcome was last recorded: when the streak's first failed attempt was sent and how many
-- attempts failed in a row since. Only outcomes at the destination's current generation are
-- recorded; a success, or the first outcome at a newer generation, starts it over. The actor
-- disables the destination after 24 h failing and 20 consecutive failures.
CREATE TABLE delivery_failure_streaks (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    failures INTEGER NOT NULL CHECK (failures >= 0),
    since INTEGER,
    PRIMARY KEY (tenant_id, destination_id),
    CHECK ((failures = 0) = (since IS NULL))
) STRICT;

-- Destinations deleted from U12's table, kept so a batch the engine routed before it saw the
-- deletion commits its rows for the destination as skipped(destination_off) instead of queueing
-- them or opening a digest window again, and so a replay requeues nothing for it.
CREATE TABLE deleted_destinations (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    deleted_at INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, destination_id)
) STRICT;
