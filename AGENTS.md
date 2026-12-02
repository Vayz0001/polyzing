# PolyZing

A self-hosted, customizable Polymarket notification hub in Rust: sources (Polygon chain logs, Polymarket APIs, a connector API for other apps) feed typed user rules, and alerts go to a web inbox, Discord, signed webhooks and a live stream. It reads only public market data. It never holds keys or places orders.

Design: the architecture and build plan live outside this repo for now (ARCHITECTURE.md and BUILD-PLAN.md in the planning folder). They are the source of truth for module boundaries and frozen contracts.

## Commands
- `./check`: everything that must pass. It needs cargo (pinned by rust-toolchain.toml), cargo-deny, gitleaks and shellcheck.
- Dev server ports are 18000 and up. The default bind is 127.0.0.1:18080.
- Tests never touch the network. ./check runs them inside an empty network namespace where the host allows it, and prints `NETWORK NOT ISOLATED` where it doesn't. CI always isolates.

## Rules for this repo
- **Money and sizes are integers.** Use fixed-point types from `polyzing-core::money`, never floats. Floats and lossy casts are denied in money modules.
- **Time goes through `Clock`.** Direct `sleep`, `interval`, `SystemTime::now` and `Instant::now` are banned by clippy, so tests can drive time with `ManualClock`.
- **Commit before delivery.** An alert is committed to SQLite, together with its outbox rows, before anything is sent. Delivery is at-least-once. A crash must never lose a committed alert.
- **One writer.** Only the writer thread writes to SQLite. Everything else sends it jobs.
- **Tenants are explicit.** Every user-owned row carries `tenant_id`. Every query on user data filters by it, even though self-host has one tenant.
- **Parse at the boundary.** Network input, connector events, rules and config are validated into typed values at the edge. Unknown fields are rejected.
  - Exception: upstream Polymarket API responses (Data API, Gamma) ignore unknown fields, but count and log them by name, and recorded fixtures stay strict in CI. Everything users and connectors send stays deny-unknown.
- **Every network call has a timeout.** Outbound webhooks go through the SSRF guard.
- **Contracts are frozen.** Trait and function signatures fixed by the scaffold units change only with owner approval.
- **Deliberate traps:**
  - Dependencies are exact-pinned (`=x.y.z`), and `.cargo/config.toml` refuses versions younger than 7 days.
  - `deny.toml` bans aws-lc, openssl, zstd, arc-swap, hickory, chrono and serenity on purpose; see its reasons.
  - clippy `disallowed-methods` also bans jiff's `now` and system time-zone calls; every path in that list must resolve, so a renamed API fails clippy instead of silently unbanning it.

## Stop and ask before
- Adding or changing a dependency, or a feature of one.
- Changing a frozen contract, a public API, the connector or webhook payload format, a migration or config names.
- Anything touching auth, sessions, API keys, webhook secrets, the Discord token or the SSRF guard.
- Weakening any check, lint or deny rule.
- Pushing to main. Every change is a PR, opened one at a time.
