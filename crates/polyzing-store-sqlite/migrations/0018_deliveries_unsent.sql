-- U59: indexes that keep the outbox claim (A §7.2) off finished rows, so its cost follows the
-- rows not yet sent and never a destination's history or how many windows are unfinished. The
-- claim and next_due queries repeat each WHERE term word for word: SQLite uses a partial index
-- only for a query whose terms imply it.

-- A destination's unfinished rows, in claim order.
CREATE INDEX deliveries_unsent ON deliveries (tenant_id, destination_id, priority, seq, id)
    WHERE status IN ('pending', 'retrying', 'leased');

-- An alert's transitions at a destination that a later one may wait for: unfinished ones, and
-- members of windows, which wait while their window's digest row is unfinished. Sent and other
-- finished transition rows and digest rows stay out.
CREATE INDEX deliveries_alert_waits ON deliveries (alert_id, destination_id, transition_n)
    WHERE alert_id IS NOT NULL AND status IN ('pending', 'retrying', 'leased', 'digested');

-- A destination's unfinished digest rows by seq: whether a digest row has an unfinished one
-- before it is one search.
CREATE INDEX deliveries_unsent_digests ON deliveries (tenant_id, destination_id, seq)
    WHERE transition_id IS NULL AND status IN ('pending', 'retrying', 'leased');

-- A window's rows, its digest row (the one without an alert) found by key. Replaces 0002's
-- deliveries_digest (digest_id), which this one's first column still serves.
DROP INDEX deliveries_digest;
CREATE INDEX deliveries_digest ON deliveries (digest_id, alert_id) WHERE digest_id IS NOT NULL;
