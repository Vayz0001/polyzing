-- U59: the outbox's unfinished rows (pending, retrying, leased), so a claim (A §7.2) walks them
-- instead of every row of a destination or every transition of an alert, and its cost follows the
-- rows not yet sent and not the history. The claim and next_due queries repeat each WHERE term
-- word for word: SQLite uses a partial index only for a query whose terms imply it.

-- A destination's unfinished rows, in claim order.
CREATE INDEX deliveries_unsent ON deliveries (tenant_id, destination_id, priority, seq, id)
    WHERE status IN ('pending', 'retrying', 'leased');

-- An alert's unfinished transition rows at a destination: what a later transition waits for.
-- Digest rows have no alert and stay out.
CREATE INDEX deliveries_unsent_alert ON deliveries (alert_id, destination_id, transition_n)
    WHERE alert_id IS NOT NULL AND status IN ('pending', 'retrying', 'leased');

-- A destination's unfinished digest rows: the windows whose members a later row waits for.
CREATE INDEX deliveries_unsent_digests ON deliveries (tenant_id, destination_id, digest_id)
    WHERE transition_id IS NULL AND status IN ('pending', 'retrying', 'leased');

-- A window's rows, and within it an alert's members by transition: whether an unfinished window
-- holds an earlier transition of an alert is one lookup, not a walk of the window. Replaces
-- 0002's deliveries_digest (digest_id), which this one's first column still serves.
DROP INDEX deliveries_digest;
CREATE INDEX deliveries_digest ON deliveries (digest_id, alert_id, destination_id, transition_n)
    WHERE digest_id IS NOT NULL;
