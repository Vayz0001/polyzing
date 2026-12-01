-- U09c: what the flood guard restores after a restart (A §6.5).
--
-- Ids are the 16 bytes of a UUID, times Unix milliseconds.

-- Each immediate delivery the engine assigned a Human destination, as its flood guard counted
-- it, written at batch commit from the route outcome: the delivery row cannot tell it later, as
-- a correction the store moves into its firing's open digest window looks like any digested
-- row. Rows past the guard's 60 s window are deleted as new ones are written.
CREATE TABLE flood_assignments (
    delivery_id BLOB PRIMARY KEY CHECK (length(delivery_id) = 16),
    tenant_id BLOB NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    destination_id BLOB NOT NULL CHECK (length(destination_id) = 16),
    at INTEGER NOT NULL
) STRICT;

CREATE INDEX flood_assignments_at ON flood_assignments (at);
