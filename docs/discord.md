# Discord

In Discord, open the channel's settings, then **Integrations → Webhooks**. Create a webhook and copy its URL. In PolyZing, open **Destinations**, add a **Discord webhook**, paste the URL, save, and use **Verify** to send a test message without mentions. Add the destination to a rule and send a connector test event. No bot, gateway connection or inbound port is required.

For mentions, first allow specific numeric role or user IDs on the destination, then select them on the rule route and set its minimum mention severity. Use the route's quiet, digest or silent settings to reduce noise. A message with a mention is not sent silently. Repeated bursts can put a Human destination on digest; acknowledge a latched flood alert in the inbox after addressing the cause.

Treat the URL as a password: anyone with it can post to that channel. If exposed, delete it in Discord, create a replacement and update the destination. A permanent Discord rejection can disable the destination; check its status, replace the URL if necessary, verify and re-enable it. Delivery is at least once, so a retry after a lost response can produce a duplicate message.
