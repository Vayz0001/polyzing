# Discord

In Discord, open the channel's settings, then **Integrations → Webhooks**. Create a webhook and copy its URL. In PolyZing, open **Destinations**, add a **Discord webhook**, paste the URL, save, and choose **Send a test message** to check delivery without mentions. Add the destination to a rule and send a connector test event. No bot, gateway connection or inbound port is required.

For mentions, first allow specific numeric role or user IDs on the destination. Select allowed roles using the checkboxes in the rule editor. Configure user mentions through the API with `mention.users` on the route. Set a minimum mention severity and use the route's quiet, digest or silent settings to reduce noise. A message with a mention is not sent silently. Repeated bursts can put a Human destination on digest; acknowledge a latched flood alert in the inbox after addressing the cause.

Treat the URL as a password: anyone with it can post to that channel. If exposed, delete it in Discord, create a replacement and update the destination. A permanent Discord rejection can disable the destination; check its status, replace the URL if necessary, choose **Send a test message**, and re-enable it. Delivery is at least once, so a retry after a lost response can produce a duplicate message.

## Who can use the alert buttons

Alerts the Discord bot posts carry **Mute 1 h (here)**, **Snooze rule 1 h** and **Acknowledge** buttons. Members with the Manage Server permission (or Administrator) can always press them. To let others press them in a server, open **Discord bot** in PolyZing and, under that server, allow a role or a user by its numeric ID: in Discord, turn on Developer Mode (User Settings, Advanced), then right-click the role or user and choose **Copy ID**. A member holding an allowed role, or an allowed user, can then press the buttons in that server only. Each server holds at most 100 allowed roles and users. Removing an entry takes effect at the next press. Anyone else who presses gets a refusal only they can see, and nothing changes.

Only the Owner's web session can see or change the list; API keys cannot. Through the API it is `GET` and `POST /v1/discord/guilds/{guild}/button-allowlist` with `{"kind": "role", "id": "<id>"}` or `{"kind": "user", "id": "<id>"}`, and `DELETE /v1/discord/guilds/{guild}/button-allowlist/{kind}/{id}`. If PolyZing's record of a server is removed, or the account is deleted, the server's list goes with it. The list is not part of a data export, like the record of which servers the bot is in.
