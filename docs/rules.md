# Rules

Open **Rules** and choose a connector preset (all events from a source or app warnings), or edit the trigger and condition as JSON. Start with one source, send a test event from **Connector**, and inspect the resulting alert before adding destinations. The [rule schema](openapi/rule.schema.json) defines `polyzing.rule/v1`; the [connector rule example](openapi/examples/rule_a3_app_warnings.json) shows how to combine conditions and cooldowns.

- **Match:** select sources and event kinds. Kind patterns may end in `*`, such as `app.*`. Add typed conditions on fields such as `event.severity`, `event.tags` or `event.amount.total`. Amounts are decimal strings. A missing field is unknown, not zero. The event's arbitrary `data` is not searchable by rules.
- **Frequency:** fire every time, once, or after a cooldown. Group a cooldown when different subjects should not silence one another. An optional maximum age counts from the event's `occurred_at`.
- **Severity and routes:** inherit event severity, set a fixed level, or use the first matching severity tier. Set each route's minimum severity and, for Discord, choose immediate or digest delivery. An explicit empty route list still records alerts for inbox, stream and pull. At API creation, omitted routes use destinations marked for automatic routing.
- **Pause vs. mute:** pause to stop new fires. Mutes and quiet hours change delivery, not whether an alert is recorded. A `human` mute leaves Machine webhooks alone. Severity at or above the mute's bypass level still delivers. A match that fires consumes its frequency allowance even if all routes are muted.

The alert detail shows which rule version fired and what happened on each route. Polymarket triggers (`trade`, `position.changed`, `book.price_move`, `book.depth_change`, `market.created` and `market.resolution`) use the built-in sources. [Configuration](configuration.md) explains when they run and how `POLYZING_SOURCES` switches them off.
