#!/usr/bin/env bash
# install.sh: install a named PolyZing release on Linux (x86_64 or aarch64).
#
# Download it, read it, then run it:
#   curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/Vayz0001/polyzing/main/install.sh
#   less install.sh
#   bash install.sh --version v0.1.0
#
# It downloads polyzing-linux-<arch>.tar.gz and SHA256SUMS from the GitHub release, checks the
# tarball against its SHA256SUMS line, checks the tarball's build-provenance attestation when gh is
# installed (failing closed), and installs only the polyzing binary. Run --help for the options.
#
# POLYZING_INSTALL_BASE_URL is for the installer's own tests only (examples/install_test.sh). It
# replaces https://github.com/Vayz0001/polyzing with a file:/// URL or http://127.0.0.1:<port>, and
# the installer then reads <base>/releases/download/<version>/<asset> and
# <base>/raw/<version>/docs/polyzing.service. It is not a PolyZing setting.
set -euo pipefail

readonly REPO=Vayz0001/polyzing
readonly SIGNER_WORKFLOW="github.com/$REPO/.github/workflows/release.yml"
readonly UNIT_DIR=/etc/systemd/system
readonly SERVICE_USER=polyzing
readonly DATA_DIR=/var/lib/polyzing

usage() {
  cat <<'EOF'
Usage: install.sh --version vX.Y.Z [--prefix DIR] [--systemd] [--dry-run] [--yes]

Installs the named PolyZing release's binary at DIR/bin/polyzing, after checking it against the
release's SHA256SUMS and, when the GitHub CLI (gh) is installed, its build-provenance attestation.

Options:
  --version vX.Y.Z  The release tag to install. Required: there is no "latest".
  --prefix DIR      Install under DIR (default /usr/local).
  --systemd         Also install the release's docs/polyzing.service, create the polyzing user
                    and /var/lib/polyzing, and reload systemd. Does not enable or start it.
                    Needs root and the default prefix (the unit runs /usr/local/bin/polyzing).
  --dry-run         Download and verify into a temporary directory, print every action that
                    would change the system, and change nothing.
  --yes             Do not ask for confirmation.
  -h, --help        Print this help.

The script never calls sudo. Where root is needed (the default prefix, --systemd), run the whole
script as root.
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'install.sh: %s\n' "$*" >&2; }
die() {
  warn "$*"
  exit 1
}

# How to run the script without a pipe, printed when it cannot go on without a version.
how_to_download() {
  cat >&2 <<EOF

Download the installer, read it, then run it with the release you chose:
  curl --proto '=https' --tlsv1.2 -fsSLO https://raw.githubusercontent.com/$REPO/main/install.sh
  less install.sh
  bash install.sh --version vX.Y.Z
Releases: https://github.com/$REPO/releases
EOF
}

version=""
prefix=/usr/local
systemd=no
dry_run=no
assume_yes=no

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --version)
      [ "$#" -ge 2 ] || die "--version needs a value, such as v0.1.0"
      version=$2
      shift 2
      ;;
    --version=*)
      version=${1#--version=}
      shift
      ;;
    --prefix)
      [ "$#" -ge 2 ] || die "--prefix needs a directory"
      prefix=$2
      shift 2
      ;;
    --prefix=*)
      prefix=${1#--prefix=}
      shift
      ;;
    --systemd)
      systemd=yes
      shift
      ;;
    --dry-run)
      dry_run=yes
      shift
      ;;
    --yes)
      assume_yes=yes
      shift
      ;;
    *)
      warn "unknown argument: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$version" ]; then
  warn "--version is required: name the release to install, such as --version v0.1.0"
  # Piped from curl (stdin is not a terminal): explain the safer way in.
  if [ ! -t 0 ]; then
    how_to_download
  fi
  exit 2
fi

# The tag goes into URLs and paths, so only release-shaped tags are accepted.
if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  die "not a release tag: $version (expected vX.Y.Z or vX.Y.Z-suffix)"
fi

case "$prefix" in
  /*) ;;
  *) die "--prefix must be an absolute path: $prefix" ;;
esac
prefix=${prefix%/}

arch=$(uname -m)
case "$arch" in
  x86_64 | aarch64) ;;
  *) die "unsupported architecture: $arch (releases exist for Linux x86_64 and aarch64 only)" ;;
esac
os=$(uname -s)
[ "$os" = Linux ] || die "unsupported system: $os (releases exist for Linux only)"

readonly asset="polyzing-linux-$arch.tar.gz"
readonly bin_dir="$prefix/bin"
readonly dest="$bin_dir/polyzing"

curl_protocols='=https'
github=https://github.com/$REPO
raw_base=https://raw.githubusercontent.com/$REPO
if [ -n "${POLYZING_INSTALL_BASE_URL:-}" ]; then
  base=${POLYZING_INSTALL_BASE_URL%/}
  if ! [[ "$base" =~ ^(file:///|http://127\.0\.0\.1:[0-9]+(/|$)) ]]; then
    die "POLYZING_INSTALL_BASE_URL is for tests: it takes a file:/// URL or http://127.0.0.1:<port> only"
  fi
  warn "TEST MODE: downloading from $base instead of GitHub"
  curl_protocols='=file,http'
  github=$base
  raw_base=$base/raw
fi
readonly release_url="$github/releases/download/$version"
readonly unit_url="$raw_base/$version/docs/polyzing.service"

is_root() { [ "$(id -u)" -eq 0 ]; }

# Runs a command that changes the system, or with --dry-run only prints it.
change() {
  if [ "$dry_run" = yes ]; then
    printf 'would run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

# The nearest existing directory at or above $1.
existing_parent() {
  local dir=$1
  while [ ! -d "$dir" ]; do
    dir=$(dirname -- "$dir")
  done
  printf '%s\n' "$dir"
}

if [ "$systemd" = yes ]; then
  if [ "$dry_run" = no ] && ! is_root; then
    die "--systemd creates the polyzing user and writes $UNIT_DIR, so it needs root: run this script as root (for example with sudo) or leave out --systemd"
  fi
  command -v systemctl >/dev/null 2>&1 || die "--systemd needs systemctl, which is not installed"
  if [ "$dry_run" = no ] && ! getent passwd "$SERVICE_USER" >/dev/null; then
    command -v useradd >/dev/null 2>&1 || die "--systemd needs useradd to create the $SERVICE_USER user"
  fi
fi

if [ "$dry_run" = no ]; then
  writable=$(existing_parent "$bin_dir")
  if [ ! -w "$writable" ]; then
    die "cannot write $writable: run this script as root for $prefix, or pick a --prefix you own, such as --prefix \"\$HOME/.local\""
  fi
fi

tmp=$(mktemp -d)
cleanup() { rm -rf -- "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fetch() {
  curl --proto "$curl_protocols" --proto-redir "$curl_protocols" --tlsv1.2 -fsSL \
    --connect-timeout 15 --max-time 300 --retry 3 --retry-delay 2 \
    -o "$2" -- "$1" || die "download failed: $1"
}

say "PolyZing $version for Linux $arch"
say "downloading $asset and SHA256SUMS from $release_url"
fetch "$release_url/$asset" "$tmp/$asset"
fetch "$release_url/SHA256SUMS" "$tmp/SHA256SUMS"

# Only the line for this asset is checked, so a missing line for it is a failure rather than a skip.
sums_line=$(awk -v name="$asset" '$2 == name || $2 == "*" name' "$tmp/SHA256SUMS")
[ -n "$sums_line" ] || die "SHA256SUMS has no line for $asset"
[ "$(printf '%s\n' "$sums_line" | wc -l)" -eq 1 ] || die "SHA256SUMS has more than one line for $asset"
[[ "$sums_line" =~ ^[0-9a-f]{64}\ [\ *]polyzing-linux-(x86_64|aarch64)\.tar\.gz$ ]] ||
  die "SHA256SUMS line for $asset is malformed"
if ! (cd "$tmp" && printf '%s\n' "$sums_line" | sha256sum --check --strict --quiet -); then
  die "checksum mismatch for $asset: nothing was installed"
fi
say "checksum ok: $asset matches SHA256SUMS"

# The release attests every tarball listed in SHA256SUMS (subject-checksums), so the tarball itself
# is the subject to verify.
if command -v gh >/dev/null 2>&1; then
  say "verifying the build-provenance attestation with gh"
  if ! gh attestation verify "$tmp/$asset" --repo "$REPO" \
    --signer-workflow "$SIGNER_WORKFLOW" --source-ref "refs/tags/$version" \
    --deny-self-hosted-runners >&2; then
    die "attestation check failed for $asset: nothing was installed (if gh is not logged in, run gh auth login and try again)"
  fi
  say "attestation ok"
else
  say "attestation check skipped: gh (the GitHub CLI) is not installed. To check it by hand:"
  say "  gh attestation verify $asset --repo $REPO --signer-workflow $SIGNER_WORKFLOW"
fi

mkdir -- "$tmp/extract"
tar -xzf "$tmp/$asset" -C "$tmp/extract" --no-same-owner --no-same-permissions -- polyzing ||
  die "$asset does not contain a polyzing binary"
binary=$tmp/extract/polyzing
if [ -L "$binary" ] || [ ! -f "$binary" ]; then
  die "polyzing in $asset is not a regular file"
fi
chmod 0755 "$binary"
# The release binaries are built on Ubuntu 24.04 and need glibc 2.39 or newer. An empty
# environment keeps the user's POLYZING_* settings out of this check.
if ! env -i "$binary" help >/dev/null 2>&1; then
  die "the $arch binary does not run here; release binaries need glibc 2.39 or newer (ldd --version)"
fi

if [ "$systemd" = yes ]; then
  say "downloading docs/polyzing.service at $version"
  fetch "$unit_url" "$tmp/polyzing.service"
  exec_start=$(sed -n 's/^ExecStart=\([^[:space:]]*\).*/\1/p' "$tmp/polyzing.service")
  [ -n "$exec_start" ] || die "polyzing.service at $version has no ExecStart line"
  if [ "$exec_start" != "$dest" ]; then
    die "polyzing.service at $version runs $exec_start, but this install puts the binary at $dest: use the default --prefix with --systemd"
  fi
fi

say ""
say "This will:"
say "  install the polyzing binary at $dest (mode 0755)"
if [ "$systemd" = yes ]; then
  say "  install polyzing.service at $UNIT_DIR/polyzing.service (mode 0644)"
  say "  create the system user $SERVICE_USER if it does not exist, and $DATA_DIR (mode 0700)"
  say "  run systemctl daemon-reload (the service is not enabled or started)"
fi

if [ "$dry_run" = no ] && [ "$assume_yes" = no ]; then
  # Read the answer from the terminal: when the script itself arrives on stdin, stdin is not ours.
  if [ -t 0 ]; then
    answer_from=/dev/stdin
  elif { : </dev/tty; } 2>/dev/null; then
    answer_from=/dev/tty
  else
    die "no terminal to confirm on: run it again with --yes"
  fi
  printf 'Continue? [y/N] '
  read -r answer <"$answer_from" || answer=""
  case "$answer" in
    y | Y | yes | YES) ;;
    *) die "cancelled: nothing was installed" ;;
  esac
fi

if [ "$dry_run" = yes ]; then
  say ""
  say "dry run: these commands are printed, not run"
fi

if [ ! -d "$bin_dir" ]; then
  change install -d -m 0755 -- "$bin_dir"
fi
# A temporary name beside the target, then a rename, so a running polyzing is never half-written.
change install -m 0755 -- "$binary" "$dest.new"
change mv -f -- "$dest.new" "$dest"

if [ "$systemd" = yes ]; then
  if getent passwd "$SERVICE_USER" >/dev/null; then
    say "user $SERVICE_USER exists"
  else
    nologin=/bin/false
    for shell in /usr/sbin/nologin /sbin/nologin; do
      if [ -x "$shell" ]; then
        nologin=$shell
        break
      fi
    done
    group_flag=--user-group
    if getent group "$SERVICE_USER" >/dev/null; then
      group_flag="--gid=$SERVICE_USER"
    fi
    change useradd --system "$group_flag" --home-dir "$DATA_DIR" --no-create-home \
      --shell "$nologin" "$SERVICE_USER"
  fi
  # An existing data directory is left as it is; systemd's StateDirectory= keeps its owner right.
  if [ ! -d "$DATA_DIR" ]; then
    change install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" -- "$DATA_DIR"
  fi
  change install -m 0644 -- "$tmp/polyzing.service" "$UNIT_DIR/polyzing.service"
  change systemctl daemon-reload
fi

if [ "$dry_run" = yes ]; then
  say ""
  say "dry run complete: nothing was changed"
  exit 0
fi

say ""
# The CLI has no --version command, so the release tag is what identifies the install.
say "installed PolyZing $version at $dest"
say "sha256 $(sha256sum -- "$dest" | awk '{ print $1 }')"
if [ "$systemd" = yes ]; then
  say ""
  say "The service is installed but not enabled or started. Next, as root:"
  say "  install -d -m 0700 /etc/polyzing   # optional settings file: /etc/polyzing/polyzing.env (docs/self-hosting.md)"
  say "  systemctl enable --now polyzing"
  say "  journalctl -u polyzing -f"
  say "Then print the setup link with the pz function from the unit's header comment: pz admin setup-url"
fi
