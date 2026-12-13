# Configuration

Set environment variables before starting PolyZing. `polyzing config check` validates the active sections and prints effective values with secrets redacted; it does not start the server. The defaults below are for the binary. Compose sets the data directory and bind address for the container; see [self-hosting](self-hosting.md).

| Variable | Default | Meaning |
|---|---|---|
| `POLYZING_DATA_DIR` | `./data` | Directory for SQLite, the master key and backups. |
| `POLYZING_BIND` | `127.0.0.1:18080` | Listen address and port. Keep it private behind the TLS proxy. |
| `POLYZING_PUBLIC_URL` | Unset | External URL for links and origin checks. Use the HTTPS origin for remote access. |
| `POLYZING_ROLES` | `all` | Run all roles in one process. Partial role sets are not supported. |
| `POLYZING_ADMIN_PASSWORD_FILE` | Unset | Path to a file holding the first Owner password. |
| `POLYZING_LOG` | `info` | Tracing filter, such as `warn,polyzing_engine=debug`. The `h2`, `hyper`, `hyper_util`, `reqwest` and `rustls` targets log at `info` at most, because their debug lines can name the hosts they connect to and an RPC host can carry its key. The cap matches by target prefix, so `hyper` also covers `hyper_rustls` and `rustls` covers `rustls_platform_verifier`. A directive lifts it only when it names a capped target or a module in it, has no `[span]` or `{field}` part and sets `debug` or `trace`, as in `debug,hyper_util=debug`. `reqwest` and `rustls` log through the `log` crate, which is not forwarded, so naming them shows nothing yet. |
| `POLYZING_BACKUP_AT` | `03:30` | Daily backup time, UTC `HH:MM`. |
| `POLYZING_BACKUP_KEEP` | `7` | Number of newest snapshots kept by the daily job; minimum 1. |
| `POLYZING_WEBHOOK_ALLOWED_CIDRS` | Empty | Comma-separated CIDRs exempted from normal webhook egress restrictions. Leave unset outside controlled tests. |
| `POLYZING_DISCORD_TOKEN_FILE` | Unset | Path to a file holding the Discord bot token, such as a Compose secret. Unset means no bot: the bot page shows the setup steps and bot-channel destinations are unavailable. The token is never stored or logged. |
| `POLYZING_DISCORD_PROXY` | Unset | Replacement Discord HTTP(S) origin for tests. Not a forward proxy. |
| `POLYZING_LIMIT_RULES` | `unlimited` | Rules per tenant. |
| `POLYZING_LIMIT_ANY_RULES` | `200` | Rules with unrestricted subjects per tenant. |
| `POLYZING_LIMIT_WALLETS` | `unlimited` | Followed wallets. |
| `POLYZING_LIMIT_MARKETS` | `unlimited` | Followed markets. |
| `POLYZING_LIMIT_BOOK_TOKENS` | `unlimited` | Book tokens. |
| `POLYZING_LIMIT_DETECTORS_PER_TOKEN` | `16` | Distinct book detectors per token. |
| `POLYZING_LIMIT_DESTINATIONS` | `unlimited` | Destinations per tenant. |
| `POLYZING_LIMIT_DESTINATION_KINDS` | `all` | Allowed kinds. To restrict the current kinds, use `webhook`, `discord_webhook`, `discord_bot_channel`, or several separated by commas. |
| `POLYZING_LIMIT_SOURCES` | `unlimited` | Connector sources per tenant. |
| `POLYZING_LIMIT_MEMBERS` | `unlimited` | Members per tenant. |
| `POLYZING_LIMIT_DELIVERIES_PER_DAY` | `unlimited` | Daily deliveries per tenant. |
| `POLYZING_LIMIT_API_RATE` | `50` | Ingest requests per second per key; minimum 1. |
| `POLYZING_LIMIT_API_BURST` | `100` | Ingest burst per key; minimum 1. |
| `POLYZING_RETENTION_ALERTS_DAYS` | `90` | Alerts and transitions. |
| `POLYZING_RETENTION_EVENTS_DAYS` | `30` | Connector and system events. |
| `POLYZING_RETENTION_DELIVERIES_DAYS` | `30` | Delivery history and digest windows. |
| `POLYZING_RETENTION_AUDIT_LOG_DAYS` | `365` | Audit log. |
| `POLYZING_RETENTION_SUPPRESSIONS_DAYS` | `7` | Recorded suppressions. |
| `POLYZING_RETENTION_RULE_COUNTERS_DAYS` | `400` | Daily rule counters. |
| `POLYZING_RETENTION_USAGE_DAYS` | `400` | Daily usage totals. |
| `POLYZING_RETENTION_PUBLIC_EVENTS_DAYS` | `90` | Unreferenced public events. |
| `POLYZING_SOURCES` | `auto` | Polymarket source parts allowed to run: `auto` (all), `none`, or a comma-separated list of part names as the health page shows them. A part runs only while a rule (active or shadow) needs it, so this can only switch parts off. Exceptions to rule demand: when `gamma_catalogue` is enabled, a market search (`GET /v1/markets`) or pasting market URLs into a list runs it for 10 minutes; a connector event that names a market token can trigger a Data API lookup, even with `none`; and known or unknown market conditions may be refreshed on Gamma while the catalogue runs. See [Privacy](privacy.md). |
| `POLYZING_RPC_WSS` | publicnode, dRPC | Comma-separated Polygon RPC WebSocket endpoints, one per provider. `wss://` only; `ws://` is accepted for loopback addresses. Treat as a secret when it carries a key. The chain source connects to them only while a rule needs it. |
| `POLYZING_RPC_HTTPS` | publicnode, dRPC | The providers' HTTPS endpoints, in the same order as `POLYZING_RPC_WSS`; set both lists or neither. `https://` only; `http://` is accepted for loopback addresses. |
| `POLYZING_RPC_HOT` | `1` | How many providers, from the first, carry the live subscriptions; the rest stand by. 1 up to the number of providers, and at most one may stand by, so with three providers it must be at least 2. |
| `POLYZING_CONTRACTS_FILE` | Unset | Path to a JSON contract registry replacing the built-in Polygon one. It must list an exchange of each protocol, `ctf_v1` and `pm_v2`, or the config is refused. |
| `POLYZING_DATA_API_URL` | `https://data-api.polymarket.com` | Polymarket Data API origin. |
| `POLYZING_GAMMA_URL` | `https://gamma-api.polymarket.com` | Polymarket Gamma API origin. |
| `POLYZING_CLOB_URL` | `https://clob.polymarket.com` | Polymarket CLOB REST origin. |
| `POLYZING_CLOB_WS_URL` | `wss://ws-subscriptions-clob.polymarket.com/ws/market` | Polymarket CLOB market WebSocket. |

Resource counts accept `unlimited` or a whole number, including zero. Retention accepts 1 to 36,500 whole days. Delivery retention cannot exceed alert retention. Blank limit, retention, backup and source values use their defaults. The Polymarket URLs must use `https://` or `wss://` except on loopback addresses, and the REST ones are origins without a path. Retention does not delete backups; set an off-host backup policy separately.
