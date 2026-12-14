#!/usr/bin/env bash
# Tests for install.sh against a fake release in a temporary directory. No network: the installer
# reads the release through POLYZING_INSTALL_BASE_URL=file://..., and runs with a PATH of only the
# tools it needs, plus fakes for uname, gh and systemctl.
#
# Run: bash examples/install_test.sh
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
installer=$root/install.sh
bash_bin=$(command -v bash)
version=v9.9.9

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() {
  printf 'FAIL %s\n' "$1"
  sed 's/^/     | /' "$work/out"
  failures=$((failures + 1))
}

# A release laid out as the installer expects under its base URL.
make_release() {
  local site=$1 arch
  local dir=$site/releases/download/$version
  mkdir -p -- "$dir" "$site/raw/$version/docs" "$work/build"
  printf '#!/bin/sh\necho "fake polyzing $*"\n' >"$work/build/polyzing"
  chmod 0755 "$work/build/polyzing"
  for arch in x86_64 aarch64; do
    tar -czf "$dir/polyzing-linux-$arch.tar.gz" -C "$work/build" polyzing
  done
  (cd -- "$dir" && sha256sum polyzing-linux-aarch64.tar.gz polyzing-linux-x86_64.tar.gz >SHA256SUMS)
  cp -- "$root/docs/polyzing.service" "$site/raw/$version/docs/polyzing.service"
}

good=$work/good
make_release "$good"

# The x86_64 tarball no longer matches its SHA256SUMS line.
bad=$work/bad
make_release "$bad"
printf 'tampered' >>"$bad/releases/download/$version/polyzing-linux-x86_64.tar.gz"

# SHA256SUMS lists only the aarch64 tarball.
noline=$work/noline
make_release "$noline"
sed -i '/x86_64/d' "$noline/releases/download/$version/SHA256SUMS"

# Only the tools the installer needs, so a real gh or systemctl on this host is never used.
fakebin=$work/bin
mkdir -p -- "$fakebin"
for tool in awk cat chmod curl dirname env getent gzip id install mkdir mktemp mv rm sed sh \
  sha256sum tar wc; do
  path=$(command -v "$tool") || {
    echo "missing tool for the test: $tool"
    exit 1
  }
  ln -s -- "$path" "$fakebin/$tool"
done
cat >"$fakebin/uname" <<'EOF'
#!/bin/sh
case "$1" in
  -m) printf '%s\n' "$FAKE_ARCH" ;;
  -s) echo Linux ;;
  *) exit 1 ;;
esac
EOF
cat >"$fakebin/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$FAKE_LOG"
EOF
chmod 0755 "$fakebin/uname" "$fakebin/systemctl"

# A gh that records its arguments and exits with $FAKE_GH_EXIT, on its own PATH entry.
ghbin=$work/ghbin
mkdir -p -- "$ghbin"
cat >"$ghbin/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >>"$FAKE_LOG"
exit "$FAKE_GH_EXIT"
EOF
chmod 0755 "$ghbin/gh"

# run SITE ARCH EXTRA_PATH ARGS...: runs the installer in an empty environment, output in
# $work/out, and sets $status.
run() {
  local site=$1 arch=$2 extra_path=$3
  shift 3
  : >"$work/log"
  set +e
  env -i PATH="$extra_path$fakebin" HOME="$work/home" FAKE_ARCH="$arch" FAKE_LOG="$work/log" \
    FAKE_GH_EXIT="${FAKE_GH_EXIT:-0}" POLYZING_INSTALL_BASE_URL="file://$site" \
    "$bash_bin" "$installer" "$@" </dev/null >"$work/out" 2>&1
  status=$?
  set -e
}

has() { grep -qF -- "$1" "$work/out"; }

prefix=$work/p-good
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] &&
  [ "$(stat -c %a "$prefix/bin/polyzing")" = 755 ] &&
  cmp -s "$prefix/bin/polyzing" "$work/build/polyzing" &&
  [ ! -e "$prefix/bin/polyzing.new" ] &&
  has "installed PolyZing $version at $prefix/bin/polyzing" &&
  has "attestation check skipped"; then
  pass "good checksum installs into the prefix (mode 0755), attestation skipped without gh"
else
  fail "good checksum installs into the prefix (mode 0755), attestation skipped without gh"
fi

prefix=$work/p-arm
run "$good" aarch64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && has "polyzing-linux-aarch64.tar.gz"; then
  pass "aarch64 installs the aarch64 tarball"
else
  fail "aarch64 installs the aarch64 tarball"
fi

prefix=$work/p-again
mkdir -p -- "$prefix/bin"
chmod 0700 "$prefix/bin"
printf 'old' >"$prefix/bin/polyzing"
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -eq 0 ] && cmp -s "$prefix/bin/polyzing" "$work/build/polyzing" &&
  [ "$(stat -c %a "$prefix/bin")" = 700 ]; then
  pass "reinstall replaces the binary and leaves an existing bin directory's mode alone"
else
  fail "reinstall replaces the binary and leaves an existing bin directory's mode alone"
fi

prefix=$work/p-bad
run "$bad" x86_64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -ne 0 ] && [ ! -e "$prefix" ] && has "checksum mismatch"; then
  pass "bad checksum fails and installs nothing"
else
  fail "bad checksum fails and installs nothing"
fi

prefix=$work/p-noline
run "$noline" x86_64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -ne 0 ] && [ ! -e "$prefix" ] && has "SHA256SUMS has no line for polyzing-linux-x86_64.tar.gz"; then
  pass "a SHA256SUMS without the asset's line fails and installs nothing"
else
  fail "a SHA256SUMS without the asset's line fails and installs nothing"
fi

prefix=$work/p-arch
run "$good" mips64 "" --version "$version" --prefix "$prefix" --yes
if [ "$status" -ne 0 ] && [ ! -e "$prefix" ] && has "unsupported architecture: mips64"; then
  pass "unknown architecture fails"
else
  fail "unknown architecture fails"
fi

prefix=$work/p-nover
run "$good" x86_64 "" --prefix "$prefix" --yes
if [ "$status" -eq 2 ] && [ ! -e "$prefix" ] && has "--version is required" &&
  has "Download the installer, read it, then run it"; then
  pass "missing --version fails and, piped, explains how to download and read the script"
else
  fail "missing --version fails and, piped, explains how to download and read the script"
fi

for tag in latest 1.2.3 v1.2 "v1.2.3/../x"; do
  run "$good" x86_64 "" --version "$tag" --prefix "$work/p-tag" --yes
  if [ "$status" -ne 0 ] && [ ! -e "$work/p-tag" ] && has "not a release tag"; then
    pass "version '$tag' is refused"
  else
    fail "version '$tag' is refused"
  fi
done

prefix=$work/p-dry
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --dry-run
if [ "$status" -eq 0 ] && [ ! -e "$prefix" ] && has "would run: install -m 0755" &&
  has "dry run complete: nothing was changed"; then
  pass "dry run prints the actions and changes nothing"
else
  fail "dry run prints the actions and changes nothing"
fi

prefix=$work/p-gh-fail
FAKE_GH_EXIT=1 run "$good" x86_64 "$ghbin:" --version "$version" --prefix "$prefix" --yes
if [ "$status" -ne 0 ] && [ ! -e "$prefix" ] && has "attestation check failed" &&
  grep -qF "gh attestation verify" "$work/log"; then
  pass "attestation failure fails closed and installs nothing"
else
  fail "attestation failure fails closed and installs nothing"
fi

prefix=$work/p-gh-ok
FAKE_GH_EXIT=0 run "$good" x86_64 "$ghbin:" --version "$version" --prefix "$prefix" --yes
if [ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && has "attestation ok" &&
  grep -qF -- "polyzing-linux-x86_64.tar.gz --repo Vayz0001/polyzing" "$work/log" &&
  grep -qF -- "--source-ref refs/tags/$version" "$work/log"; then
  pass "a passing attestation check installs"
else
  fail "a passing attestation check installs"
fi

if command -v setsid >/dev/null 2>&1; then
  prefix=$work/p-noyes
  : >"$work/log"
  set +e
  setsid -w env -i PATH="$fakebin" HOME="$work/home" FAKE_ARCH=x86_64 FAKE_LOG="$work/log" \
    POLYZING_INSTALL_BASE_URL="file://$good" \
    "$bash_bin" "$installer" --version "$version" --prefix "$prefix" </dev/null >"$work/out" 2>&1
  status=$?
  set -e
  if [ "$status" -ne 0 ] && [ ! -e "$prefix" ] && has "no terminal to confirm on"; then
    pass "without --yes and without a terminal it refuses and installs nothing"
  else
    fail "without --yes and without a terminal it refuses and installs nothing"
  fi
else
  echo "skip without --yes and without a terminal (no setsid)"
fi

set +e
env -i PATH="$fakebin" FAKE_ARCH=x86_64 POLYZING_INSTALL_BASE_URL=https://example.com \
  "$bash_bin" "$installer" --version "$version" --prefix "$work/p-url2" --yes </dev/null >"$work/out" 2>&1
status=$?
set -e
if [ "$status" -ne 0 ] && [ ! -e "$work/p-url2" ] && has "POLYZING_INSTALL_BASE_URL is for tests"; then
  pass "the test override refuses anything but file:/// and 127.0.0.1"
else
  fail "the test override refuses anything but file:/// and 127.0.0.1"
fi

if [ "$(id -u)" -ne 0 ]; then
  run "$good" x86_64 "" --version "$version" --systemd --yes
  if [ "$status" -ne 0 ] && has "needs root" && [ ! -s "$work/log" ]; then
    pass "--systemd without root fails and explains"
  else
    fail "--systemd without root fails and explains"
  fi
else
  echo "skip --systemd without root (running as root)"
fi

run "$good" x86_64 "" --version "$version" --systemd --dry-run
if [ "$status" -eq 0 ] && has "would run: systemctl daemon-reload" &&
  has "would run: install -m 0644 --" && has "/etc/systemd/system/polyzing.service" &&
  ! has "systemctl enable" && [ ! -s "$work/log" ]; then
  pass "--systemd --dry-run prints the unit steps, runs no systemctl and never enables"
else
  fail "--systemd --dry-run prints the unit steps, runs no systemctl and never enables"
fi

run "$good" x86_64 "" --version "$version" --prefix "$work/p-sd" --systemd --dry-run
if [ "$status" -ne 0 ] && has "use the default --prefix with --systemd"; then
  pass "--systemd refuses a prefix the unit does not run"
else
  fail "--systemd refuses a prefix the unit does not run"
fi

run "$good" x86_64 "" -h
if [ "$status" -eq 0 ] && has "Usage: install.sh --version vX.Y.Z"; then
  pass "-h prints the help"
else
  fail "-h prints the help"
fi

if [ "$failures" -ne 0 ]; then
  printf '%s install.sh test(s) failed\n' "$failures"
  exit 1
fi
echo "all install.sh tests passed"
