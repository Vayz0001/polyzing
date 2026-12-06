-- U13i: one public_events row per content of a fact revision (A §7.5 include_event).
--
-- A transition names the event row it reflects, and two contents can share a fact revision: the
-- Data API's provisional trade leg and the chain's, or a chain leg and its reorg reinclusion. With
-- one row per (fact_key, revision), the later content's transition named the earlier payload or
-- none. SQLite cannot change a primary key in place, so the table is rebuilt keyed by id with
-- (fact_key, revision, content_hash) unique. Every row is copied with its id, so every
-- alert_transitions.event_id still resolves. The unique key's index also finds rows by fact_key
-- and revision. Nothing references public_events by foreign key, so dropping the old table breaks
-- none. Public facts stay global, with no tenant.

CREATE TABLE public_events_new (
    fact_key TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 65535),
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    kind TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash BLOB NOT NULL CHECK (length(content_hash) = 32),
    UNIQUE (fact_key, revision, content_hash)
) STRICT;

INSERT INTO public_events_new (fact_key, revision, id, kind, occurred_at, observed_at,
    payload_json, content_hash)
SELECT fact_key, revision, id, kind, occurred_at, observed_at, payload_json, content_hash
FROM public_events;

DROP TABLE public_events;

ALTER TABLE public_events_new RENAME TO public_events;

CREATE INDEX public_events_observed ON public_events (observed_at);
