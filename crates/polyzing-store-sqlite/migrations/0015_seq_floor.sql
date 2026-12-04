-- U24b: the instance's seq floor (A §7.6, §10.7).
--
-- Pull, SSE resume and the inbox stream use global seq positions as cursors, so a seq must never
-- be handed out twice. On open the writer starts after the highest seq it can still find, and
-- every table it reads goes with its tenant: deleting the tenant that held the highest seqs would
-- otherwise let a restart reuse them and hide a surviving tenant's new rows from its cursors.
-- Deleting a tenant raises seq_floor to the highest seq committed so far, in the same
-- transaction, and store.rs reads it with the other seq columns.
ALTER TABLE instance ADD COLUMN seq_floor INTEGER NOT NULL DEFAULT 0 CHECK (seq_floor >= 0);
