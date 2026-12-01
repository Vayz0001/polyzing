-- U08d: durable system notices of delivery (A §7.3): a destination's disable and its expiry
-- reports, committed with their cause and kept until the engine raises them.
--
-- Ids are the 16 bytes of a UUID, times Unix milliseconds.

-- One notice per system event the engine is to raise, under the event id minted when the notice
-- was committed, so every retry raises the same event. The transaction that disables a
-- destination enqueues its destination_disabled notice. A deliveries_expired notice is one expiry
-- report of a destination: expire counts each expired row into the latest report until the engine
-- reads it, which seals it, then starts the next, due at least an hour after it, with the
-- max_delivery_delay its actor applied (the report's details name it). A deleted destination's
-- reports are due from its deletion on. A
-- destination is not a foreign key: its notices outlive its deletion.
CREATE TABLE system_notices (
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    event_id BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    destination_kind TEXT NOT NULL
        CHECK (destination_kind IN ('webhook', 'discord_webhook', 'discord_bot_channel')),
    kind TEXT NOT NULL CHECK (kind IN ('deliveries_expired', 'destination_disabled')),
    due_at INTEGER NOT NULL,
    expired INTEGER CHECK (expired IS NULL OR expired >= 1),
    max_delivery_delay_ms INTEGER CHECK (max_delivery_delay_ms IS NULL OR max_delivery_delay_ms >= 0),
    error TEXT,
    failures INTEGER CHECK (failures IS NULL OR failures >= 1),
    sealed INTEGER NOT NULL DEFAULT 0 CHECK (sealed IN (0, 1)),
    raised INTEGER NOT NULL DEFAULT 0 CHECK (raised IN (0, 1)),
    CHECK ((kind = 'deliveries_expired') = (expired IS NOT NULL)),
    CHECK ((kind = 'deliveries_expired') = (max_delivery_delay_ms IS NOT NULL)),
    CHECK ((kind = 'destination_disabled') = (error IS NOT NULL)),
    CHECK (kind = 'destination_disabled' OR failures IS NULL)
) STRICT;

CREATE INDEX system_notices_due ON system_notices (tenant_id, due_at, event_id) WHERE raised = 0;
CREATE INDEX system_notices_expiry_reports
    ON system_notices (tenant_id, destination_id, due_at) WHERE kind = 'deliveries_expired';

-- Storing a notice's event, as its tenant's event under the notice's id, retires the notice in the
-- same transaction (the engine's commit_batch): no crash can leave the event stored and the notice
-- due, and an insert that conflicts stores nothing and retires nothing. A raised notice stays only
-- while it times the next report: an expiry report of a destination that still exists, until the
-- next one replaces it. Every other raised notice is deleted.
CREATE TRIGGER system_notices_raised AFTER INSERT ON events
BEGIN
    UPDATE system_notices SET raised = 1 WHERE event_id = NEW.id AND tenant_id = NEW.tenant_id;
    DELETE FROM system_notices
    WHERE event_id = NEW.id AND tenant_id = NEW.tenant_id
      AND (kind = 'destination_disabled'
           OR destination_id IN (SELECT destination_id FROM deleted_destinations
                                 WHERE tenant_id = NEW.tenant_id));
END;
