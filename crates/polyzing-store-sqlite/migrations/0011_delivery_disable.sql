-- U08c: the writer-side send fence and the store-decided disable (A §7.1, §7.3).
--
-- Times are Unix milliseconds.

-- Bumped each time a destination is turned back on (from any other status to active). mark_sent
-- captures it, and an attempt's outcome counts toward the failure streak, or disables the
-- destination, only while it is unchanged: a request authorized before a re-enable never touches
-- the new streak.
ALTER TABLE destinations ADD COLUMN activation_epoch INTEGER NOT NULL DEFAULT 0
    CHECK (activation_epoch >= 0);

-- The destination's activation epoch when mark_sent authorized the request of the row's current
-- claim; every claim clears it with claim_sent_at.
ALTER TABLE deliveries ADD COLUMN claim_sent_epoch INTEGER;

-- When the streak's latest failed attempt was sent: the disable rule measures the streak from
-- since to it, by send time, whatever order outcomes are recorded in.
ALTER TABLE delivery_failure_streaks ADD COLUMN latest INTEGER
    CHECK (latest IS NULL OR (since IS NOT NULL AND latest >= since));

UPDATE delivery_failure_streaks SET latest = since;
