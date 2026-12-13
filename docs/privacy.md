# Privacy

The self-hosted instance keeps connector events, alert facts and history, rules, delivery records, usage and audit records in its local database. Only send data you intend to store and share. Avoid passwords, API keys and unrelated personal data in event bodies, tags and `data`.

When you configure a destination, matching alerts leave the host for that destination. Discord receives the rendered alert; a signed webhook gets machine-readable facts and may include the original event if the route enables that option. Anyone with a relevant read key can pull or stream the data that scope permits. The built-in Polymarket sources send identifiers to outside providers: Polygon RPC providers receive wallet addresses and token IDs, the Polymarket Data API wallet addresses, condition IDs and token IDs, Gamma condition IDs, and the CLOB token IDs. Most of this happens while a rule needs a source, with these exceptions:

- A connector event naming a market token PolyZing does not know yet makes it look the token up on the Data API, even with `POLYZING_SOURCES=none`.
- The condition ID of any market a connector event names, known or not, is queued for a Gamma refresh, which is sent while the catalogue runs.
- A market search (the rule editor or `GET /v1/markets`) or pasting market URLs into a list runs the Gamma catalogue for 10 minutes. The search text and URLs are matched locally and never sent.

[Retention](configuration.md) governs local history, not copied snapshots, logs or data already sent to receivers. Apply a separate retention policy to backups and downstream systems. Removing a destination stops future delivery but does not erase copies already received.

Revoking a key blocks new authenticated requests with that key, including SSE reconnects. An already-open SSE stream keeps running because the key is checked only when the stream opens.
