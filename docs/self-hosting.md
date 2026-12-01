# Self-hosting PolyZing

One container, one SQLite database on a named volume. This page is the quickstart; the image's
smoke test in `.github/workflows/docker.yml` runs the commands in the "Quickstart" block below,
word for word.

## Quickstart

You need Docker with the Compose plugin. In a checkout of this repository:

```sh
cp docker-compose.example.yml docker-compose.yml
docker compose up -d
docker compose exec polyzing polyzing admin setup-url
```

The last command prints a one-time setup link on your terminal only (never in the container logs).
Open it in a browser on the same host, choose the Owner password (12 characters or more) and log in.
Then add a source, send its test event and see the alert in the inbox.

The container binds `0.0.0.0:18080` inside and Compose publishes it on `127.0.0.1:18080` of the
host, so nothing is reachable from the network until you add a reverse proxy.

The image is distroless (no shell), runs as UID 65532 and keeps all state in `/data`. Its
`HEALTHCHECK` runs `polyzing healthcheck`. It ships `df` because the backup free-space check
runs it; without a `df` on the PATH backups are refused.

## First boot

On first boot PolyZing creates the master key (`/data/keys/master.key`) and, unless an Owner can be
created another way, a one-time setup token in `/data/setup-token` (mode 0600). The log shows the
token file's path, never the token. `polyzing admin setup-url` prints
`<POLYZING_PUBLIC_URL or http://127.0.0.1:18080>/setup?token=...`. Setup works once: it sets the
password and deletes the token file.

For an unattended install, set `POLYZING_ADMIN_PASSWORD_FILE` to a file holding the Owner's password
(a Compose secret, see the commented `secrets:` blocks in `docker-compose.example.yml`), or run
`polyzing admin set-password`, which reads the password from stdin.

Setup through the link is Linux-only: the token file's owner is checked through `/proc/self`.

## Reverse proxy and `POLYZING_PUBLIC_URL`

The session cookie is `Secure`, so remote access needs a TLS reverse proxy. Behind one:

- Set `POLYZING_PUBLIC_URL` to the address people type, for example `https://alerts.example.com`.
  The CSRF check accepts only that origin (and loopback when no URL is set); without it every
  login and form post from the proxied address is refused. HSTS is sent when it is https.
- Forward the request headers. The proxy must send `Forwarded` or `X-Forwarded-For` (Caddy's
  `reverse_proxy` does; a plain nginx `proxy_pass` does not until you add
  `proxy_set_header X-Forwarded-For $remote_addr;`).

Caddy:

```
alerts.example.com {
    reverse_proxy 127.0.0.1:18080
}
```

## /metrics

`GET /metrics` answers a loopback client or the logged-in Owner. A request that carries
`Forwarded`, `X-Forwarded-For` or `X-Real-IP` is not a loopback client, which is why a proxy that
sends them cannot expose metrics to the internet. Two consequences:

- A proxy that does not send those headers makes every outside request look like it came from
  loopback. Make the proxy forward them.
- Through Docker's published port the peer is the bridge gateway, not loopback. Scrape from the
  Owner's session, or from inside the container network.

## Discord

`POLYZING_DISCORD_PROXY` is a replacement origin, not a forward proxy. It is an
`http(s)://host[:port]` that every Discord request is sent to instead of `https://discord.com`,
with the same path. It exists for tests against a fake Discord. Do not set it to reach Discord
through an HTTP proxy.

The bot token comes from `POLYZING_DISCORD_TOKEN_FILE` (a Compose secret), never from a plain
variable.

## Backups and the master key

PolyZing writes a backup (`VACUUM INTO`) daily at 03:30 UTC (`POLYZING_BACKUP_AT`), before every
migration, and on demand with `docker compose exec polyzing polyzing backup`. The last 7 are kept
(`POLYZING_BACKUP_KEEP`). A backup is refused when free space is below 1.2 times the database.

The master key lives outside the database, in `/data/keys/master.key`. It decrypts the stored
webhook secrets and Discord settings and keys the API-key hashes. **A database backup without the
key cannot be used for those.** Copy the key to somewhere else and keep it apart from the backups:

```sh
docker compose cp polyzing:/data/keys/master.key ./master.key.backup
```

## Without Docker: systemd

`docs/polyzing.service` is the unit (with `RestartForceExitStatus=75`: exit 75 is a fatal storage
error that asks the supervisor for a restart). The `admin` commands must run as the service's user
and with its environment, so run them as a transient unit with the unit's settings instead of as
yourself. `--pipe` connects your terminal's stdin and stdout to the command, which `set-password`
and `setup-url` need:

```sh
sudo systemd-run --pipe --wait --collect \
  --property=DynamicUser=yes --property=StateDirectory=polyzing \
  --setenv=POLYZING_DATA_DIR=/var/lib/polyzing \
  /usr/local/bin/polyzing admin setup-url

sudo systemd-run --pipe --wait --collect \
  --property=DynamicUser=yes --property=StateDirectory=polyzing \
  --setenv=POLYZING_DATA_DIR=/var/lib/polyzing \
  /usr/local/bin/polyzing admin set-password
```

Match the properties and environment to the ones in your unit. These commands were not run
against a real unit when this page was written.
