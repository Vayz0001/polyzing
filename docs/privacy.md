# Privacy

The self-hosted instance keeps connector events, alert facts and history, rules, delivery records, usage and audit records in its local database. Only send data you intend to store and share. Avoid passwords, API keys and unrelated personal data in event bodies, tags and `data`.

When you configure a destination, matching alerts leave the host for that destination. Discord receives the rendered alert; a signed webhook gets machine-readable facts and may include the original event if the route enables that option. Anyone with a relevant read key can pull or stream the data that scope permits. This build does not connect to built-in Polymarket feeds.

[Retention](configuration.md) governs local history, not copied snapshots, logs or data already sent to receivers. Apply a separate retention policy to backups and downstream systems. Revoking a key or removing a destination stops access or future delivery; it does not erase copies already received.
