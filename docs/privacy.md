# Privacy

The self-hosted instance keeps connector events, alert facts and history, rules, delivery records, usage and audit records in its local database. Only send data you intend to store and share. Avoid passwords, API keys and unrelated personal data in event bodies, tags and `data`.

When you configure a destination, matching alerts leave the host for that destination. Discord receives the rendered alert; a signed webhook gets machine-readable facts and may include the original event if the route enables that option. Anyone with a relevant read key can pull or stream the data that scope permits. The built-in Polymarket sources connect to Polygon RPC providers and Polymarket's public APIs only while a rule needs them; their requests can name the markets and wallets your rules follow.

[Retention](configuration.md) governs local history, not copied snapshots, logs or data already sent to receivers. Apply a separate retention policy to backups and downstream systems. Removing a destination stops future delivery but does not erase copies already received.

Revoking a key blocks new authenticated requests with that key, including SSE reconnects. An already-open SSE stream keeps running because the key is checked only when the stream opens.
