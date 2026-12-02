-- U24: indexes the pruner reads by (A §10.4). Each one lets a prune batch or the check that keeps a
-- row find its rows through an index instead of scanning a table.

-- The transitions that reflect an event or public fact: such an event is kept with its alert.
CREATE INDEX alert_transitions_event ON alert_transitions (event_id) WHERE event_id IS NOT NULL;

-- A tenant's delivery rows by age.
CREATE INDEX deliveries_created ON deliveries (tenant_id, created_at);

-- A tenant's closed digest windows by age, and the windows of one destination.
CREATE INDEX digests_closed ON digests (tenant_id, closed_at) WHERE closed_at IS NOT NULL;
CREATE INDEX digests_destination ON digests (tenant_id, destination_id);

-- Rule counters and usage by day, swept across tenants.
CREATE INDEX rule_counters_day ON rule_counters (day);
CREATE INDEX usage_daily_day ON usage_daily (day);

-- Public facts by age.
CREATE INDEX public_events_observed ON public_events (observed_at);
