-- U59: the outbox's unfinished rows (pending, retrying, leased), so a claim (A §7.2) walks them
-- instead of every row of a destination or every transition of an alert, and its cost follows the
-- rows not yet sent and not the history. The claim and next_due queries repeat each WHERE term
-- word for word: SQLite uses a partial index only for a query whose terms imply it.

-- A destination's unfinished rows, in claim order.
CREATE INDEX deliveries_unsent ON deliveries (tenant_id, destination_id, priority, seq, id)
    WHERE status IN ('pending', 'retrying', 'leased');

-- An alert's unfinished transition rows at a destination: what a later transition waits for.
CREATE INDEX deliveries_unsent_alert ON deliveries (alert_id, destination_id, transition_n)
    WHERE status IN ('pending', 'retrying', 'leased');

-- A destination's unfinished digest rows: the windows whose members a later row waits for.
CREATE INDEX deliveries_unsent_digests ON deliveries (tenant_id, destination_id, digest_id)
    WHERE transition_id IS NULL AND status IN ('pending', 'retrying', 'leased');
