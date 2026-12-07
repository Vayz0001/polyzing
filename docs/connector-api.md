# Connector API

## Send events

On **Connector**, create a source and keep its default rule to see alerts in the inbox. Copy the source's `events:write` key when shown. Send the key as `Authorization: Bearer …`, never in the URL. In Bash, with `BASE` set to the instance origin:

```sh
read -rs POLYZING_KEY
printf 'Authorization: Bearer %s\n' "$POLYZING_KEY" | curl -fsS --max-time 15 -H @- \
  -H 'Content-Type: application/json' --data '{"kind":"app.deploy","title":"Deployed","dedup_key":"deploy-42"}' "$BASE/v1/events"
unset POLYZING_KEY
```

Only `kind` and `title` are required. The key selects the source. A new event returns 201 after commit. Retry a timed-out request with the same `dedup_key` and body: while retained, a matching event returns 200 and does not fire again; changed content returns 409. On 429 or 503, honor `Retry-After` when present. A batch is `{"events":[...]}` (1–100 items, 256 KiB request cap). One invalid item rejects the entire batch with 422; a valid batch returns 200 with ordered `created`, `duplicate` or `conflict` results.

## Read alerts or events

Create a separate key on **Connector** with `alerts:read`, `events:read`, or both; it needs no source. Pull starts at the oldest retained row if `after` is absent. Pass the opaque `next` as `after` while `more` is true. A `gap` means retention removed rows since the requested cursor.

SSE starts at the live tail unless you supply `Last-Event-ID` (preferred over `after`). Persist each processed frame's `id` and reuse it on reconnect. A `gap` frame reports missing history; handle it before continuing. Keepalives carry no payload. With a read key in `POLYZING_KEY`, run [the SSE example](../examples/sse_consumer.py) with `python3 examples/sse_consumer.py "$BASE/v1/stream?topics=alerts"`, then send an event from another terminal. It prints one JSON frame and exits. Pass `LAST_EVENT_ID` to resume from a saved ID.

## Receive a signed webhook

Create a **Webhook** destination and copy the signing secret when shown. Route a rule to that destination. Run [the Python receiver](../examples/webhook_receiver.py) with the secret in `WEBHOOK_SECRET`; it binds `127.0.0.1:18082` by default (`WEBHOOK_PORT` overrides the port). Point the destination to the receiver through HTTPS; for a loopback-only test, see the [test-only egress setting](security.md). Choose **Send a signed ping** to check delivery. The receiver checks the timestamp and HMAC of the raw body before acknowledging. A production receiver should enforce request limits, persist processed `webhook-id` values to avoid duplicate effects, and return 2xx only after durable acceptance. A retry keeps the ID but can have a different timestamp. During rotation both secrets sign for 24 hours.

## Endpoint reference

These are the implemented API and operations endpoints, not browser form routes. See the [OpenAPI document](openapi.yaml) for schemas, scopes and problem responses. The spec also reserves operations for future milestones; those are not listed here. Source, key and tenant management require an Owner session; writes with a session also require origin and CSRF checks.

| Path | Methods | Purpose |
|---|---|---|
| `/healthz` | GET | Liveness |
| `/readyz` | GET | Readiness |
| `/metrics` | GET | Prometheus metrics (loopback or Owner) |
| `/v1/openapi.yaml` | GET | OpenAPI document |
| `/v1/openapi/{*file}` | GET | Referenced schemas and examples; `file` may include subdirectories |
| `/v1/events` | GET, POST | Pull or ingest events |
| `/v1/events/{id}/explain` | GET | Explain one rule's decision on an event (`?rule=`) |
| `/v1/sources` | GET, POST | List or create sources |
| `/v1/sources/{id}` | GET, PATCH, DELETE | Inspect, change or delete a source |
| `/v1/sources/{id}/test-event` | POST | Submit a test event |
| `/v1/keys` | GET, POST | List or create API keys |
| `/v1/keys/{id}` | DELETE | Revoke a key |
| `/v1/alerts` | GET | Pull alert transitions |
| `/v1/alerts/{id}` | GET | Inspect an alert |
| `/v1/alerts/{id}/transitions` | GET | Read transition history |
| `/v1/alerts/{id}/deliveries` | GET | Read delivery history |
| `/v1/alerts/{id}/ack` | POST | Acknowledge a system alert or flood trip |
| `/v1/stream` | GET | Follow committed alerts and events over SSE |
| `/v1/rules` | GET, POST | List or create rules |
| `/v1/rules/validate` | POST | Validate a rule |
| `/v1/rules/dry-run` | POST | Run a rule over stored events and legs, with its coverage |
| `/v1/rules/{id}` | GET, PUT, DELETE | Inspect, replace or delete a rule |
| `/v1/rules/{id}/status` | POST | Change rule status |
| `/v1/rules/{id}/versions` | GET | List rule versions |
| `/v1/rules/{id}/test` | POST | Send a synthetic test alert |
| `/v1/lists` | GET, POST | List or create lists |
| `/v1/lists/{id}` | GET, PATCH, DELETE | Inspect, rename or delete a list |
| `/v1/lists/{id}/members` | POST | Add members |
| `/v1/lists/{id}/members/{member}` | DELETE | Remove a member |
| `/v1/mutes` | GET, POST | List or create mutes |
| `/v1/mutes/{id}` | DELETE | Remove a mute |
| `/v1/destinations` | GET, POST | List or create destinations |
| `/v1/destinations/{id}` | GET, PATCH, DELETE | Inspect, change or delete a destination |
| `/v1/destinations/{id}/verify` | POST | Send a test request or message |
| `/v1/destinations/{id}/replay` | POST | Requeue eligible skipped deliveries |
| `/v1/destinations/{id}/rotate-secret` | POST | Rotate a webhook signing secret |
| `/v1/discord/bot` | GET | Read the bot's setup status and invite URL |
| `/v1/discord/guilds` | GET | List the guilds the bot is installed in |
| `/v1/discord/guilds/{guild}/channels` | GET | List channels the bot can post in |
| `/v1/discord/guilds/{guild}/roles` | GET | List mentionable roles |
| `/v1/discord/guilds/{guild}/button-allowlist` | GET, POST | List or add roles and users allowed to use alert buttons (Owner session only) |
| `/v1/discord/guilds/{guild}/button-allowlist/{kind}/{id}` | DELETE | Remove an allowed role or user (Owner session only) |
| `/v1/tenant` | GET, PATCH | Read or change tenant settings |
| `/v1/schedules` | GET, POST | List or create quiet-hour schedules |
| `/v1/schedules/{id}` | GET, PUT, DELETE | Inspect, replace or delete a schedule |
| `/v1/markets` | GET | Search the market catalogue |
