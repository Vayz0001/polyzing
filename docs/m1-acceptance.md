# Milestone 1 acceptance (U26)

Each M1 acceptance item and the test that proves it. `./check` runs all of them. "e2e" is
`crates/polyzing-e2e/tests/it/`, run in-process through `run_with` on a `ManualClock`. "bin" is
`crates/polyzing/tests/it/`, run on the real `polyzing` binary, which restarts need.

| # | Acceptance item | Test |
|---|---|---|
| 1 | Source and key through the API; a connector rule with severity tiers and a mention, routed to a Discord webhook and a signed webhook | `polyzing_e2e::scenario::configure`, used by every U26 test |
| 2 | One POST reaches both fakes and an SSE client, the inbox lists it, and both deliveries show `sent` | e2e `u26_m1::one_post_reaches_both_fakes_the_stream_and_the_inbox_and_a_duplicate_sends_nothing` |
| 3 | A duplicate POST sends nothing | same test: 200 `duplicate` with the same id, no new request, `attempts` stays 1 |
| 4 | One key with two bodies gives `created` and `conflict` | same test: a bare repost is 409, and a batch gives `[created, conflict]` |
| 5 | Severity tiers pick the level; only a critical alert mentions the role | e2e `u26_m1::severity_tiers_pick_the_level_and_only_critical_mentions_the_role` |
| 6 | A rule with no routes fires into the inbox and SSE only | e2e `u26_m1::a_rule_without_routes_fires_into_the_inbox_and_the_stream_only` |
| 7 | A `human` mute keeps the webhook delivering and gives Discord `muted`; a critical alert still reaches Discord | e2e `u26_m1::a_human_mute_keeps_the_webhook_mutes_discord_and_spares_critical` |
| 8 | Quiet `skip` overnight still lists the alert in the inbox | e2e `u26_m1::quiet_skip_overnight_drops_discord_but_the_inbox_still_lists_the_alert` |
| 9 | Quiet hours give exactly one digest and leave the Machine route alone | e2e `u23_quiet::quiet_hours_send_one_digest_when_they_end_even_after_a_restart` (U23) |
| 10 | A flood trip digests Discord while the webhook keeps delivering | e2e `u26_m1::the_flood_guard_digests_discord_while_the_webhook_keeps_delivering` |
| 11 | A Discord 401 disables the destination and shows a banner and an ops-destination message | e2e `u26_m1::a_discord_401_disables_it_with_a_banner_and_a_message_to_the_ops_destination` |
| 12 | A saved rule change is used by the next ingest | e2e `u26_m1::a_saved_rule_change_applies_to_the_next_event` |
| 13 | kill -9 mid-delivery, then restart, delivers the same `webhook-id` | bin `u26_m1::kill_9_mid_delivery_then_restart_resends_each_held_alert_with_its_webhook_id`, and U25a's `u25a_skeleton::the_walking_skeleton_delivers_survives_kill_9_and_refuses_a_second_serve` |
| 14 | No M1 operation in `docs/openapi.yaml` answers 501 | bin `u26_m1::no_milestone_1_operation_answers_501_on_the_real_binary` (U25a's `u25a_openapi` prints the full 501 list) |
| 15 | No M1 stub is left | bin `u26_m1::no_stub_is_left_for_a_milestone_1_unit`. The "remaining stubs" step of `./check` lists only U17b, U19a, U24, U24b, U36 and U45 (milestones 2 and 3) |

## Writing tests on a ManualClock

Some app work runs on the app's own clock, so a test that never moves the clock waits forever:
- an SSE stream reads committed rows at most once per `WAKE_INTERVAL` (100 ms);
- the engine raises due system notices, such as `system.destination_disabled`, every
  `SYSTEM_NOTICE_POLL` (10 s).

The U26 tests move the clock forward by those steps while they wait.

## Carry notes and M1

Notes that affect M1, checked against the code at U26 and refreshed after F4, F5, F6 and F8 on `orch/m1`. Notes for later milestones (chain,
detectors, positions, retention, presets, the Discord bot, benchmarks) are left out.

Fixed in the code:
- 413 returns `/payload-too-large`; a paused source's key is refused at ingest.
- `LoginFailed` and `LockedOut` are audited; there is one `SESSION_COOKIE` constant in `polyzing-web`.
- The serve loop's `WRITE_STALL` cuts a stalled connection; the stream limit of 8 per key is
  tested by U25a.
- The latched flood trip is stored (`alerts.flood_latched`), and the flood guard restores its last
  minute after a restart (U09c).
- Rule state is capped at 10,000 groups per rule (`MAX_GROUPS_PER_RULE`).
- `quiet_window` and `inherited_quiet` are filled (U23).
- `requeue_skipped` restarts the expiry from `replayed_at` and pins `config_generation` (U08c).
- `AlertMatch.latest_facts` is used for retractions (U13c); the writer-side send fence and the
  store-decided disable are in (U08c).
- Delivery expiry counts from `queued_at`; the failure streak comes from the store (U15b).
- Webhooks are Machine-class until U49; the rotation lock covers PATCH (U16 review).
- The rules API checks that sources exist (`has_source` in `api/rules.rs`).
- The Docker image ships `df` (busybox); the self-hosting guide covers `POLYZING_PUBLIC_URL`
  and forwarded headers.
- `admin setup-url` prints `/setup?token=`.
- A `PUT` with `"enabled": false` keeps the rule's status; only `/status` changes it, as the
  `api/rules.rs` module docs say.
- F4: `./check` parses `docs/openapi.yaml` and `docs/openapi` as YAML with PyYAML (step "docs YAML
  parses"); the check itself is the proof.
- F5: destination changes and secret rotations are audited, including `rotate-secret` and a PATCH
  that rotates. Web `f5_destination_audit::every_destination_change_is_audited_as_the_principals`;
  store `f5_destination_audit::each_destination_mutation_writes_one_entry_with_its_actor_and_target`
  and `a_destination_change_whose_audit_entry_cannot_be_written_changes_nothing`.
- F6: a deleted rule's versions and test endpoint give 404. Web
  `u21a_rules_api::a_deleted_rule_has_no_versions_and_no_test_alert`.
- F8: dropped-route warnings use one batched `events_present` read (`unraised()` in `activate.rs`).
  Store `u08_events::events_present_answers_for_the_tenant_once_across_chunks`.

- A local store failure in the Discord sender (reading the rule version) is `Retry{Network}`,
  which counts toward the destination's failure streak.
- A busy Discord webhook turn is recorded as `Http(429)` and backs off 1 s per row.
- `create_list` and its members are two writes; the rules page reads `rule_counters` once per rule.
- Per-row 429 counts are in memory only (not rechecked).
- The store-decided auto-disable of a destination is not audited (new follow-up from F5).
- U23's open follow-ups: a closer-held member moves to the next hourly window; only the latest
  member decides an alert's fate; every commit re-reads every held window.
- Owner question: a market link in public-data embeds needs a market slug in the facts (A `7.4).
