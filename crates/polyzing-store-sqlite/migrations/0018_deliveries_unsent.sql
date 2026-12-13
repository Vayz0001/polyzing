-- U59: the outbox's unfinished rows (pending, retrying, leased) of a destination, in claim order
-- (A §7.2). A claim walks this index instead of every row of the destination, so its cost follows
-- the rows not yet sent and not the destination's history. The claim and next_due queries repeat
-- the WHERE term word for word: SQLite uses a partial index only for a query whose terms imply it.
CREATE INDEX deliveries_unsent ON deliveries (tenant_id, destination_id, priority, seq, id)
    WHERE status IN ('pending', 'retrying', 'leased');
