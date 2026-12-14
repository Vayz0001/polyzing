# Self-hosting PolyZing

One container, one SQLite database on a named volume. This page is the quickstart. The image's
smoke test in `.github/workflows/docker.yml` runs the two marked command blocks below, extracted
from this file, so what you read here is what CI runs.

## Quickstart

You need Docker with the Compose plugin. In a checkout of this repository:

<!-- quickstart:start -->
```sh
cp docker-compose.example.yml docker-compose.yml
docker compose up -d
until docker compose exec -T polyzing polyzing healthcheck; do sleep 2; done
docker compose exec -T polyzing polyzing admin setup-url
```
<!-- quickstart:end -->

The wait loop matters: first boot creates the master key and the setup token before the server
answers, and `setup-url` needs the token. The last command prints a one-time setup link on your
terminal only (never in the container logs). Open it in a browser on the same host, choose the
Owner password (12 characters or more), then sign in on the login page.

The container binds `0.0.0.0:18080` inside and Compose publishes it on `127.0.0.1:18080` of the
host, so nothing is reachable from the network until you add a reverse proxy.

The image is distroless (no shell), runs as UID 65532 and keeps all state in `/data`. Its
`HEALTHCHECK` runs `polyzing healthcheck`. It ships `df` because the backup free-space check
runs it; without a `df` on the PATH backups are refused.

## Your first alert

Open **Connector**, create a source and leave its “every event from this source” rule selected.
Store the new API key somewhere private; it is shown only once. Choose **Send test event** beside
the source, then follow the link to its alert. To send future alerts elsewhere, add a
[destination](discord.md) and select it in the [rule editor](rules.md).

### Using the API instead

A rule needs a source to listen to. This block logs in, creates a source and a rule that sends
every event from it to the inbox, posts the source's test event and lists the alerts. Set
`PASSWORD` to the Owner password in a private shell before running the block. See the
[connector API](connector-api.md) for app credentials.

<!-- first-alert:start -->
```sh
BASE=${BASE:-http://127.0.0.1:18080}
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT
curl -fsS --max-time 30 -c "$JAR" -H "Origin: $BASE" --data-urlencode "password=$PASSWORD" "$BASE/login" -o /dev/null
CSRF=$(curl -fsS --max-time 30 -b "$JAR" "$BASE/" | sed -n 's/.*X-CSRF-Token": "\([^"]*\)".*/\1/p')
api() { curl -fsS --max-time 30 -b "$JAR" -H "Origin: $BASE" -H "X-CSRF-Token: $CSRF" "$@"; }
SRC=$(api -H 'Content-Type: application/json' -d '{"name":"my-app"}' "$BASE/v1/sources" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
api -H 'Content-Type: application/json' -o /dev/null \
  -d '{"schema":"polyzing.rule/v1","name":"Everything from my-app","trigger":{"kind":"connector","sources":{"ids":["'"$SRC"'"]}},"severity":"from_event","routes":[]}' \
  "$BASE/v1/rules"
api -X POST -o /dev/null "$BASE/v1/sources/$SRC/test-event"
api "$BASE/v1/alerts"
```
<!-- first-alert:end -->

The alert is committed a moment after the event, so the last command may print an empty list the
first time; run it again. Then open the inbox at `/`. Apps send their own events with an API key
(`POST /v1/keys`, scope `events:write`, then `POST /v1/events`).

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

### Secret files

Keep password files and master-key backups outside the checkout, for example in
`/srv/polyzing-secrets`, and never commit them.

A Compose `secrets: file:` is a bind mount: it keeps the host file's owner and mode. The container
runs as UID 65532, so a 0600 file owned by you cannot be read there. Either
`sudo chown 65532 /srv/polyzing-secrets/admin_password` (mode 0400 or 0600), or make it mode 0444
inside a directory only you can enter (`chmod 0700 /srv/polyzing-secrets`).

## Reverse proxy and `POLYZING_PUBLIC_URL`

The session cookie is `Secure`, so remote access needs a TLS reverse proxy. Behind one:

- Set `POLYZING_PUBLIC_URL` to the address people type, for example `https://alerts.example.com`.
  The CSRF check accepts that origin; without it every login and form post from the proxied
  address is refused. A direct loopback origin (`http://127.0.0.1:18080`) stays valid with the
  URL set, so the quickstart commands keep working. HSTS is sent when the URL is https.
- Forward the request headers. The proxy must send `Forwarded` or `X-Forwarded-For` (Caddy's
  `reverse_proxy` does; a plain nginx `proxy_pass` does not until you add
  `proxy_set_header X-Forwarded-For $remote_addr;`).

Caddy:

```
alerts.example.com {
    reverse_proxy 127.0.0.1:18080
}
```

Keep the published port on loopback. Point DNS at the proxy, expose HTTPS rather than port
18080, and recreate the Compose service after changing its environment (`docker compose up -d`).
Allow streaming responses through without buffering and keep the proxy's idle timeout above
the stream's 15-second heartbeat.
Do not record setup-link query strings, authorization headers or cookies in proxy logs.

## /metrics

`GET /metrics` answers a loopback client or the logged-in Owner. "Loopback" means a connection
made inside the service's own network namespace. A request that carries `Forwarded`,
`X-Forwarded-For` or `X-Real-IP` is not a loopback client, which is why a proxy that sends them
cannot expose metrics to the internet. Two consequences:

- A proxy that does not send those headers makes every outside request look like it came from
  loopback. Make the proxy forward them.
- Through Docker's published port the peer is the bridge gateway, which is not inside the
  container's namespace, so the host is not a loopback client. Scrape with the Owner's session, or
  from inside the container.

## Discord

`POLYZING_DISCORD_PROXY` is a replacement origin, not a forward proxy. It is an
`http(s)://host[:port]` that every Discord request is sent to instead of `https://discord.com`,
with the same path. It exists for tests against a fake Discord. Do not set it to reach Discord
through an HTTP proxy.

Use [Discord webhooks](discord.md) for channel notifications; they need no bot token. The Discord
bot needs one, set with `POLYZING_DISCORD_TOKEN_FILE` ([Configuration](configuration.md)).

## Backups and the master key

PolyZing writes a backup (`VACUUM INTO`) daily at 03:30 UTC (`POLYZING_BACKUP_AT`), before every
migration, and on demand with `docker compose exec polyzing polyzing backup`. The last 7 are kept
(`POLYZING_BACKUP_KEEP`). A backup is refused when free space is below 1.2 times the database.

The master key lives outside the database, in `/data/keys/master.key`. It decrypts the stored
webhook secrets and keys the API-key hashes. **A database backup without the key cannot be used
for those.** Copy the key somewhere outside the checkout and keep it apart from the backups:

```sh
mkdir -p -m 0700 ~/polyzing-keys
( umask 077; docker compose cp polyzing:/data/keys/master.key ~/polyzing-keys/master.key )
```

Copy completed database snapshots from `/data/backups` off the host too: a named volume is not
protection against disk failure. To restore, stop PolyZing and use a **fresh** data directory or
volume. Place the snapshot at `polyzing.db` and its matching key at `keys/master.key` before
starting the service. Use the service UID, mode 0700 for `keys/` and 0600 for both files. Do not
mix a snapshot with an old SQLite `-wal` or `-shm` file. Keep the original volume until recovery
is verified. Test restores with outbound delivery blocked: restored pending rows can send again.

## Memory

The image and `docs/polyzing.service` set `MALLOC_ARENA_MAX=2`. It is a glibc setting, not a
PolyZing one: it limits glibc's malloc to two arenas, so freed memory is reused instead of being
kept in one arena per thread. Under the benchmark load (600 live books, 10,000 rules, 1,000
wallets) the process took 629-804 MB with glibc's defaults and 132-135 MB with it
(`docs/perf.md`, note 6). It only works with glibc: the image is distroless/cc, which is glibc,
but a binary built for musl ignores it. If you run the binary some other way, set it in that
environment too.

## Install from a release

`install.sh` at the root of this repository installs a named release's binary on Linux x86_64 or
aarch64. It works once v0.1.0 is published. Download it, read it, then run it with the release you
chose; there is no "latest", and a piped `curl | bash` without `--version` is refused:

```sh
curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/Vayz0001/polyzing/main/install.sh
less install.sh
bash install.sh --version v0.1.0 --dry-run   # downloads and verifies, then prints what it would do
bash install.sh --version v0.1.0             # as root for the default /usr/local
```

It downloads `polyzing-linux-<arch>.tar.gz` and `SHA256SUMS` from the GitHub release, checks the
tarball against its line in `SHA256SUMS`, checks the build-provenance attestation when the
GitHub CLI (`gh`) is installed (and stops if that fails), and installs only the `polyzing` binary,
mode 0755, at `<prefix>/bin/polyzing`. It never runs what it downloads. `--prefix DIR` installs
elsewhere, such as `--prefix "$HOME/.local"` without root. The script never calls `sudo`, and
`bash install.sh -h` lists the options.

Release binaries are built on Ubuntu 24.04 and need glibc 2.39 or newer. The installer compares
that with `getconf GNU_LIBC_VERSION` (or `ldd --version`) and warns when the host is older.

`--systemd` (as root, default prefix) also installs `docs/polyzing.service`, creates the
`polyzing` system user and `/var/lib/polyzing` (mode 0700), and runs `systemctl daemon-reload`.
It does not enable or start the service; it prints the commands that do. An existing `polyzing`
account must be a system account with a nologin shell and its own group, and an existing
`/var/lib/polyzing` must be owned by it with mode 0700; otherwise the installer stops and says how
to fix it. The unit file is a separate trust boundary: it is fetched from the release's tag on
raw.githubusercontent.com and is not covered by `SHA256SUMS` or the attestation. Read it before
enabling the service. A future release should ship it inside the attested tarball.

To verify and install a release by hand instead, in a directory holding the tarball and
`SHA256SUMS` (set `VERSION` and `ARCH`, x86_64 or aarch64). Each step runs only if the one before
it passed:

```sh
VERSION=v0.1.0 ARCH=x86_64
ASSET=polyzing-linux-$ARCH.tar.gz
[ "$(LC_ALL=C tr -d '[:print:]\n' <SHA256SUMS | wc -c)" -eq 0 ] &&
  LINE=$(LC_ALL=C awk -v a="$ASSET" '$2 == a || $2 == "*" a { n++; r = $0 }
    END { if (n != 1 || length(r) != 66 + length(a) || substr(r, 1, 64) !~ /^[0-9a-f]+$/ ||
      substr(r, 65) != "  " a) exit 1; print r }' SHA256SUMS) &&
  printf '%s\n' "$LINE" | sha256sum --check --strict - &&
  gh attestation verify "$ASSET" --repo Vayz0001/polyzing \
    --signer-workflow github.com/Vayz0001/polyzing/.github/workflows/release.yml \
    --source-ref "refs/tags/$VERSION" --deny-self-hosted-runners &&
  [ "$(tar -tzf "$ASSET")" = polyzing ] &&
  tar -xzf "$ASSET" --no-recursion polyzing &&
  install -m 0755 polyzing /usr/local/bin/polyzing
```

The `tr` step refuses a `SHA256SUMS` holding anything but printable text and newlines (a NUL,
say, which the shell would silently drop). `awk` then checks the raw file: exactly one record
names the asset, and it is exactly a 64-hex SHA-256, two spaces and the asset name, with no
binary-mode `*` and nothing after the name. Only that record reaches `sha256sum`.
The attestation covers each tarball listed in
`SHA256SUMS`, so `gh attestation verify` takes the tarball itself.

## Without Docker: systemd

`docs/polyzing.service` is the unit: it runs as the `polyzing` user with
`/etc/polyzing/polyzing.env`, and `RestartForceExitStatus=75` (exit 75 is a fatal storage error
that asks the supervisor for a restart). Install it as the comments at the top of that file say.

The CLI commands must run as that user with that environment. Define the `pz` function from the
unit's header comment in a root shell; it runs the binary in a transient unit with the service's
settings, and `--pipe` keeps stdin and stdout on your terminal and out of the journal:

```sh
pz() {
  systemd-run --pipe --wait --collect --quiet \
    -p User=polyzing -p Group=polyzing -p UMask=0077 \
    -p Environment=POLYZING_DATA_DIR=/var/lib/polyzing \
    -p Environment=POLYZING_BIND=127.0.0.1:18080 \
    -p EnvironmentFile=-/etc/polyzing/polyzing.env \
    /usr/local/bin/polyzing "$@"
}
```

Then:

```sh
pz admin setup-url                  # the first-boot setup link
systemctl stop polyzing             # set-password refuses while the service runs
pz admin set-password < password-file
systemctl start polyzing
pz backup                           # beside the running service
```

Never run these as plain root or without the environment file: they would write files the service
cannot open, or work on another data directory.
