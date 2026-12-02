# Security

Keep PolyZing on a private listener. For remote access, use the [TLS reverse proxy setup](self-hosting.md#reverse-proxy-and-polyzing_public_url), including forwarding headers so the proxy does not accidentally expose loopback-only metrics. Keep setup links, session cookies and authorization headers out of access logs. Report vulnerabilities using [SECURITY.md](../SECURITY.md).

Use least-privilege API keys, keep a separate key per app and revoke lost keys. Destination credentials are encrypted in SQLite; a password for the Owner is stored as a hash. Keep the [master key backup](self-hosting.md#backups-and-the-master-key) separate from the database, and restrict access to both. Event and alert content is not encrypted by PolyZing; use host storage protection as needed.

Outbound webhooks use HTTPS, disallow redirects and block private or otherwise reserved targets by default. `POLYZING_WEBHOOK_ALLOWED_CIDRS` can bypass those checks for named address ranges and allow HTTP there. For a local test, set it to `127.0.0.1/32` on a disposable instance in the same network namespace as the receiver. Do not enable broad ranges or leave the exception enabled on a shared instance.
