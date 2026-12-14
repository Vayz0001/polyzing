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
# installed (failing closed), and installs only the polyzing binary. It never executes what it
# downloads. Run --help for the options.
#
# Trust: the tarball is covered by SHA256SUMS and the attestation. --systemd's polyzing.service is
# not: it is fetched from the tagged source on raw.githubusercontent.com, so it is only as
# trustworthy as the tag. A future release should ship the unit inside the attested tarball.
set -euo pipefail

readonly REPO=Vayz0001/polyzing
readonly SIGNER_WORKFLOW="github.com/$REPO/.github/workflows/release.yml"
# release.yml builds on Ubuntu 24.04, whose glibc is 2.39.
readonly MIN_GLIBC=2.39
readonly UNIT_PATH=/etc/systemd/system/polyzing.service
readonly SERVICE_USER=polyzing
readonly DATA_DIR=/var/lib/polyzing
# How long gh attestation verify may take before the install fails closed.
readonly GH_TIMEOUT=120
# Debian, Ubuntu and Fedora give system accounts uids below 1000 (SYS_UID_MAX 999).
readonly SYSTEM_UID_LIMIT=1000

usage() {
  cat <<EOF
Usage: install.sh --version vX.Y.Z [--prefix DIR] [--systemd] [--dry-run] [--yes]

Installs the named PolyZing release's binary at DIR/bin/polyzing, after checking it against the
release's SHA256SUMS and, when the GitHub CLI (gh) is installed, its build-provenance attestation.
Release binaries need glibc $MIN_GLIBC or newer.

Options:
  --version vX.Y.Z  The release tag to install. Required: there is no "latest".
  --prefix DIR      Install under DIR (default /usr/local).
  --systemd         Also install the release's docs/polyzing.service, create the polyzing system
                    user and $DATA_DIR, and reload systemd. Does not enable or start it.
                    Needs root and the default prefix (the unit runs /usr/local/bin/polyzing).
  --dry-run         Download and verify into a temporary directory, print every action that
                    would change the system, and change nothing.
  --yes             Do not ask for confirmation.
  -h, --help        Print this help.
  --test-base-url URL
                    For install.sh's own tests only: read the release from a file:/// fixture
                    instead of GitHub. Needs an explicit --prefix under \$TMPDIR (or /tmp) and
                    cannot be combined with --systemd.
  --test-gh-timeout SECONDS
                    For install.sh's own tests only, with --test-base-url: how long gh
                    attestation verify may take (default 120).

Options take their value as the next argument (--version v0.1.0, not --version=v0.1.0).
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

dry_run=no
tmp=""
stage=""
cleanup() {
  if [ -n "$stage" ]; then rm -f -- "$stage"; fi
  if [ -n "$tmp" ]; then rm -rf -- "$tmp"; fi
}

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

# The host's glibc version as MAJOR.MINOR, or nothing when it cannot be read (musl, say).
glibc_version() {
  local line version
  line=$(getconf GNU_LIBC_VERSION 2>/dev/null) || line=""
  if [ -z "$line" ] && command -v ldd >/dev/null 2>&1; then
    line=$(ldd --version 2>/dev/null | sed -n '1{/GLIBC\|GNU libc/p}') || line=""
  fi
  version=${line##* }
  if [[ "$version" =~ ^[0-9]+\.[0-9]+ ]]; then
    printf '%s\n' "${BASH_REMATCH[0]}"
  fi
}

# Warns when the host's glibc is older than the release binaries need. The binary is never run to
# find out: it would run unconfirmed, with this script's privileges.
check_glibc() {
  local have have_major have_minor need_major need_minor
  have=$(glibc_version)
  if [ -z "$have" ]; then
    warn "warning: could not read the glibc version (getconf GNU_LIBC_VERSION, ldd --version); release binaries need glibc $MIN_GLIBC or newer"
    return 0
  fi
  have_major=${have%%.*} have_minor=${have#*.}
  need_major=${MIN_GLIBC%%.*} need_minor=${MIN_GLIBC#*.}
  if [ "$have_major" -lt "$need_major" ] ||
    { [ "$have_major" -eq "$need_major" ] && [ "$have_minor" -lt "$need_minor" ]; }; then
    warn "warning: this host's glibc $have is older than the $MIN_GLIBC the release binaries need; polyzing will not start here"
  fi
}

# Sets looked_up to NAME's entry in the getent database DB and returns 0, or returns 1 when there is
# none (getent exit 2). Any other getent failure stops the install: a failed lookup is not an absent
# account. KIND names the entry in the message.
look_up() {
  local db=$1 name=$2 kind=$3 rc=0
  looked_up=$(getent "$db" "$name") || rc=$?
  case "$rc" in
    0) return 0 ;;
    2) return 1 ;;
    *) die "cannot look up $kind $name (getent $db exited $rc)" ;;
  esac
}

# Sets account_exists to yes or no, or refuses an existing account or group that is not a polyzing
# system account: adopting one silently could hand the service to someone else's user.
check_service_account() {
  local user=$1 uid gid shell group_gid
  account_exists=no
  if ! look_up passwd "$user" user; then
    if look_up group "$user" group; then
      die "group $user exists without a $user user: remove it (groupdel $user) or create the user yourself as a system account, then run this again"
    fi
    return 0
  fi
  IFS=: read -r _ _ uid gid _ _ shell <<<"$looked_up"
  [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]] || die "cannot read the $user account: $looked_up"
  if [ "$uid" -eq 0 ] || [ "$uid" -ge "$SYSTEM_UID_LIMIT" ]; then
    die "user $user (uid $uid) is not a system account: remove it or pick it apart by hand (userdel $user), then run this again"
  fi
  case "${shell##*/}" in
    nologin | false) ;;
    *) die "user $user has a login shell ($shell): set one with usermod --shell /usr/sbin/nologin $user, then run this again" ;;
  esac
  look_up group "$user" group || die "user $user has no group named $user: fix the account, then run this again"
  IFS=: read -r _ _ group_gid _ <<<"$looked_up"
  if [ "$group_gid" != "$gid" ]; then
    die "user $user's primary group is not $user (gid $gid, group $user is gid $group_gid): fix it with usermod --gid $user $user, then run this again"
  fi
  account_exists=yes
  say "$user is a system account (uid $uid, shell $shell)"
}

# Prints "missing" or "exists" for the data directory, or refuses one that is not a directory owned
# by USER:GROUP with mode 0700.
check_data_dir() {
  local dir=$1 user=$2 group=$3 owner mode
  if [ -L "$dir" ]; then
    die "$dir is a symlink: the data directory must be a real directory"
  fi
  if [ ! -e "$dir" ]; then
    say missing
    return 0
  fi
  [ -d "$dir" ] || die "$dir is not a directory"
  owner=$(stat -c %U:%G -- "$dir")
  if [ "$owner" != "$user:$group" ]; then
    die "$dir is owned by $owner, not $user:$group: fix it with chown $user:$group $dir, then run this again"
  fi
  mode=$(stat -c %a -- "$dir")
  if [ "$mode" != 700 ]; then
    die "$dir has mode $mode, not 0700: fix it with chmod 0700 $dir, then run this again"
  fi
  say exists
}

# Refuses a destination that a rename would not replace with a plain file in that directory.
check_destination() {
  local bin_dir=$1 dest=$2
  if [ -L "$bin_dir" ] && [ ! -d "$bin_dir" ]; then
    die "$bin_dir is a dangling symlink"
  fi
  if [ -e "$bin_dir" ] && [ ! -d "$bin_dir" ]; then
    die "$bin_dir is not a directory"
  fi
  if [ -L "$dest" ]; then
    die "$dest is a symlink: remove it or pick another --prefix, then run this again"
  fi
  if [ -e "$dest" ] && [ ! -f "$dest" ]; then
    die "$dest is not a regular file: remove it or pick another --prefix, then run this again"
  fi
}

# Extracts the archive's only member, a regular file named polyzing, into DIR. Anything else
# (more members, a directory, a link, a path) is refused before tar writes a byte.
extract_binary() {
  local archive=$1 dir=$2 names listing
  names=$(tar -tzf "$archive") || die "cannot read $archive"
  listing=$(tar -tvzf "$archive") || die "cannot read $archive"
  if [ "$names" != polyzing ] || [ "$(printf '%s\n' "$listing" | wc -l)" -ne 1 ] ||
    [ "${listing:0:1}" != - ]; then
    die "$archive must hold exactly one regular file named polyzing: nothing was installed"
  fi
  tar -xzf "$archive" -C "$dir" --no-recursion --no-same-owner --no-same-permissions -- polyzing ||
    die "cannot extract polyzing from $archive"
  if [ -L "$dir/polyzing" ] || [ ! -f "$dir/polyzing" ]; then
    die "polyzing in $archive is not a regular file: nothing was installed"
  fi
}

# Copies BINARY to DEST through a private staging file in BIN_DIR, then a rename on the same
# filesystem, so a running polyzing is never half-written and no one else can predict or pre-create
# the staging name. stage holds only a file this function created, so cleanup never deletes
# anything else; a dry run prints the steps with the template as a display-only name.
stage_binary() {
  local binary=$1 bin_dir=$2 dest=$3
  local template="$bin_dir/.polyzing.XXXXXXXX" target
  if [ "$dry_run" = yes ]; then
    change mktemp -- "$template"
    target=$template
  else
    check_destination "$bin_dir" "$dest"
    stage=$(mktemp -- "$template")
    target=$stage
  fi
  change cp -- "$binary" "$target"
  change chmod 0755 -- "$target"
  change mv -T -f -- "$target" "$dest"
  stage=""
}

main() {
  local version="" prefix=/usr/local prefix_given=no systemd=no assume_yes=no
  local test_mode=no test_base="" gh_timeout=$GH_TIMEOUT gh_timeout_given=no
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -h | --help)
        usage
        exit 0
        ;;
      --version | --prefix | --test-base-url | --test-gh-timeout)
        [ "$#" -ge 2 ] || die "$1 needs a value"
        case "$1" in
          --version) version=$2 ;;
          --prefix) prefix=$2 prefix_given=yes ;;
          --test-base-url) test_base=$2 test_mode=yes ;;
          --test-gh-timeout) gh_timeout=$2 gh_timeout_given=yes ;;
        esac
        shift 2
        ;;
      --version=* | --prefix=* | --test-base-url=* | --test-gh-timeout=*)
        warn "${1%%=*} takes its value as the next argument: ${1%%=*} VALUE"
        exit 2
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
  case "/$prefix/" in
    */../* | */./*) die "--prefix must not contain . or .. components: $prefix" ;;
  esac
  prefix=${prefix%/}

  # Releases come from GitHub over https. GitHub answers release downloads with a redirect to its
  # asset host, so redirects are followed, but only to https; the checksum and the attestation,
  # not the host, are what the tarball is trusted on.
  if [ "$gh_timeout_given" = yes ]; then
    [ "$test_mode" = yes ] || die "--test-gh-timeout needs --test-base-url"
    # At most three digits before the numeric compare, so a huge number cannot overflow past it.
    if ! [[ "$gh_timeout" =~ ^[1-9][0-9]{0,2}$ ]] || [ "$gh_timeout" -gt "$GH_TIMEOUT" ]; then
      die "--test-gh-timeout takes whole seconds from 1 to $GH_TIMEOUT"
    fi
  fi

  local protocols='=https' location=--location
  local github=https://github.com/$REPO raw_base=https://raw.githubusercontent.com/$REPO
  if [ "$test_mode" = yes ]; then
    local tmp_root=${TMPDIR:-/tmp} tmp_real bin_real
    tmp_root=${tmp_root%/}
    [[ "$test_base" =~ ^file:///[^?#]*$ ]] || die "--test-base-url takes a file:/// URL only"
    [ "$systemd" = no ] || die "--test-base-url cannot be combined with --systemd"
    [ "$prefix_given" = yes ] || die "--test-base-url needs an explicit --prefix under $tmp_root"
    case "$prefix" in
      "$tmp_root"/?*) ;;
      *) die "--test-base-url needs a --prefix under $tmp_root" ;;
    esac
    # Symlinks anywhere on the way could lead out of the temporary directory, so the comparison is
    # between resolved paths.
    tmp_real=$(realpath -m -- "$tmp_root")
    bin_real=$(realpath -m -- "$prefix/bin")
    case "$bin_real" in
      "$tmp_real"/?*) ;;
      *) die "--test-base-url needs a --prefix under $tmp_root: $prefix/bin resolves to $bin_real, outside $tmp_real" ;;
    esac
    warn "TEST MODE: reading the release from $test_base instead of GitHub"
    protocols='=file'
    location=--no-location
    github=${test_base%/}
    raw_base=$github/raw
  fi
  local release_url="$github/releases/download/$version"
  local unit_url="$raw_base/$version/docs/polyzing.service"

  local arch os
  arch=$(uname -m)
  case "$arch" in
    x86_64 | aarch64) ;;
    *) die "unsupported architecture: $arch (releases exist for Linux x86_64 and aarch64 only)" ;;
  esac
  os=$(uname -s)
  [ "$os" = Linux ] || die "unsupported system: $os (releases exist for Linux only)"

  local asset="polyzing-linux-$arch.tar.gz"
  local bin_dir="$prefix/bin"
  # In test mode, every later step uses the path that was checked, resolved, so a symlink moved
  # during the download or the confirmation cannot redirect the install.
  if [ "$test_mode" = yes ]; then
    bin_dir=$bin_real
  fi
  local dest="$bin_dir/polyzing"

  # Preflight: everything that can refuse without a download refuses here.
  local data_dir_state=missing
  if [ "$systemd" = yes ]; then
    if [ "$dry_run" = no ] && [ "$(id -u)" -ne 0 ]; then
      die "--systemd creates the polyzing user and writes $UNIT_PATH, so it needs root: run this script as root (for example with sudo) or leave out --systemd"
    fi
    command -v systemctl >/dev/null 2>&1 || die "--systemd needs systemctl, which is not installed"
    check_service_account "$SERVICE_USER"
    data_dir_state=$(check_data_dir "$DATA_DIR" "$SERVICE_USER" "$SERVICE_USER")
    if [ "$account_exists" = no ]; then
      say "no $SERVICE_USER user yet: the install would create the system user $SERVICE_USER"
      if [ "$data_dir_state" = exists ] || [ -e "$DATA_DIR" ]; then
        die "$DATA_DIR exists but the $SERVICE_USER user does not: move it aside, then run this again"
      fi
      if [ "$dry_run" = no ] && ! command -v useradd >/dev/null 2>&1; then
        die "--systemd needs useradd to create the $SERVICE_USER user"
      fi
    fi
    if [ -L "$UNIT_PATH" ] || { [ -e "$UNIT_PATH" ] && [ ! -f "$UNIT_PATH" ]; }; then
      die "$UNIT_PATH is not a regular file: remove it, then run this again"
    fi
  fi
  check_destination "$bin_dir" "$dest"
  if [ "$dry_run" = no ]; then
    local writable
    writable=$(existing_parent "$bin_dir")
    if [ ! -w "$writable" ]; then
      die "cannot write $writable: run this script as root for $prefix, or pick a --prefix you own, such as --prefix \"\$HOME/.local\""
    fi
  fi
  check_glibc

  tmp=$(mktemp -d)

  fetch() {
    curl -q --proto "$protocols" --proto-redir "$protocols" "$location" --max-redirs 5 --tlsv1.2 \
      -fsS --connect-timeout 15 --max-time 300 --retry 3 --retry-delay 2 \
      -o "$2" -- "$1" || die "download failed: $1"
  }

  say "PolyZing $version for Linux $arch"
  say "downloading $asset and SHA256SUMS from $release_url"
  fetch "$release_url/$asset" "$tmp/$asset"
  fetch "$release_url/SHA256SUMS" "$tmp/SHA256SUMS"

  # Only the record for this asset is checked, so a missing record is a failure rather than a skip.
  # A file with anything but printable text and newlines is refused whole: bash drops NUL bytes
  # from a command substitution, which could turn a bad record into a valid-looking one. awk then
  # does every check on the raw file: one record ties to the asset (by awk's field split, binary
  # mode "*" included), and it is exactly "<sha256>  <asset>". Only that record is handed over.
  local unprintable sums_line sums_status=0
  unprintable=$(LC_ALL=C tr -d '[:print:]\n' <"$tmp/SHA256SUMS" | wc -c)
  [ "$unprintable" -eq 0 ] || die "SHA256SUMS contains bytes other than printable text: nothing was installed"
  sums_line=$(LC_ALL=C awk -v name="$asset" '
    $2 == name || $2 == "*" name { count++; record = $0 }
    END {
      if (count == 0) exit 3
      if (count > 1) exit 4
      if (length(record) != 66 + length(name) || substr(record, 1, 64) !~ /^[0-9a-f]+$/ ||
        substr(record, 65) != "  " name) exit 5
      print record
    }' "$tmp/SHA256SUMS") || sums_status=$?
  case "$sums_status" in
    0) ;;
    3) die "SHA256SUMS has no line for $asset" ;;
    4) die "SHA256SUMS has more than one line for $asset" ;;
    5) die "SHA256SUMS line for $asset is malformed: expected \"<sha256>  $asset\"" ;;
    *) die "cannot read SHA256SUMS (awk exited $sums_status)" ;;
  esac
  if ! (cd -- "$tmp" && printf '%s\n' "$sums_line" | sha256sum --check --strict --quiet -); then
    die "checksum mismatch for $asset: nothing was installed"
  fi
  say "checksum ok: $asset matches SHA256SUMS"

  # The release attests every tarball listed in SHA256SUMS (subject-checksums), so the tarball
  # itself is the subject to verify.
  local gh_flags=(--repo "$REPO" --signer-workflow "$SIGNER_WORKFLOW"
    --source-ref "refs/tags/$version" --deny-self-hosted-runners)
  if command -v gh >/dev/null 2>&1; then
    say "verifying the build-provenance attestation with gh"
    # gh waits on the network; without timeout nothing would bound it, so the install stops.
    command -v timeout >/dev/null 2>&1 ||
      die "gh is installed but timeout is not, so the attestation check cannot be time-limited: install timeout (coreutils) and run this again"
    local bound=(timeout --kill-after=10 "$gh_timeout") gh_status=0
    "${bound[@]}" gh attestation verify "$tmp/$asset" "${gh_flags[@]}" >&2 || gh_status=$?
    if [ "$gh_status" -eq 124 ] || [ "$gh_status" -eq 137 ]; then
      die "attestation check timed out after $gh_timeout s: nothing was installed"
    fi
    if [ "$gh_status" -ne 0 ]; then
      die "attestation check failed for $asset: nothing was installed (if gh is not logged in, run gh auth login and try again)"
    fi
    say "attestation ok"
  else
    say "attestation check skipped: gh (the GitHub CLI) is not installed. To check it by hand:"
    say "  gh attestation verify $asset ${gh_flags[*]}"
  fi

  mkdir -- "$tmp/extract"
  extract_binary "$tmp/$asset" "$tmp/extract"
  local binary=$tmp/extract/polyzing

  if [ "$systemd" = yes ]; then
    say "downloading docs/polyzing.service at $version (not covered by the checksum or attestation)"
    fetch "$unit_url" "$tmp/polyzing.service"
    local exec_start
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
    say "  install polyzing.service at $UNIT_PATH (mode 0644)"
    if [ "$account_exists" = no ]; then
      say "  create the system user $SERVICE_USER"
    fi
    if [ "$data_dir_state" = missing ]; then
      say "  create $DATA_DIR (mode 0700, owned by $SERVICE_USER)"
    fi
    say "  run systemctl daemon-reload (the service is not enabled or started)"
  fi

  if [ "$dry_run" = no ] && [ "$assume_yes" = no ]; then
    # Read the answer from the terminal: when the script itself arrives on stdin, stdin is not ours.
    local answer_from answer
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
  stage_binary "$binary" "$bin_dir" "$dest"

  if [ "$systemd" = yes ]; then
    if [ "$account_exists" = no ]; then
      local nologin=/bin/false shell
      for shell in /usr/sbin/nologin /sbin/nologin; do
        if [ -x "$shell" ]; then
          nologin=$shell
          break
        fi
      done
      change useradd --system --user-group --home-dir "$DATA_DIR" --no-create-home \
        --shell "$nologin" "$SERVICE_USER"
    fi
    if [ "$data_dir_state" = missing ]; then
      change install -d -m 0700 -o "$SERVICE_USER" -g "$SERVICE_USER" -- "$DATA_DIR"
    fi
    change install -m 0644 -- "$tmp/polyzing.service" "$UNIT_PATH"
    change systemctl daemon-reload
  fi

  if [ "$dry_run" = yes ]; then
    say ""
    say "dry run complete: nothing was changed"
    return 0
  fi

  say ""
  # The CLI has no --version command, and the binary is never run, so the release tag and the
  # file's digest identify the install.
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
}

# Sourced (by the tests, to call one check), only the functions are defined.
if ! (return 0 2>/dev/null); then
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  main "$@"
fi
