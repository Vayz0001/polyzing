#!/usr/bin/env bash
# Tests for install.sh against fake releases in a temporary directory. No network: the installer
# reads fixtures through --test-base-url file://..., runs with a PATH of only the tools it needs,
# and its curl is a stand-in that serves https://github.com and raw.githubusercontent.com URLs from
# a fixture directory when a case names one ($FAKE_SITE) and refuses every other http(s) URL.
#
# Run: bash examples/install_test.sh (./check runs it).
set -euo pipefail

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
installer=$root/install.sh
bash_bin=$(command -v bash)
version=v9.9.9

tmp_root=${TMPDIR:-/tmp}
tmp_root=${tmp_root%/}
work=$(mktemp -d -p "$tmp_root")
trap 'rm -rf -- "$work"' EXIT

# Every fixture binary leaves this file behind if anything ever executes it.
marker=$work/executed

failures=0
pass() { printf 'ok   %s\n' "$1"; }
fail() {
  printf 'FAIL %s\n' "$1"
  sed 's/^/     | /' "$work/out"
  failures=$((failures + 1))
}
# verdict NAME: pass or fail NAME on the exit status of the condition just before it.
verdict() {
  if [ "$?" -eq 0 ]; then pass "$1"; else fail "$1"; fi
}

mkdir -p -- "$work/build"
# Plain redirection, not touch, so the marker appears whatever PATH the fixture runs with.
printf '#!/bin/sh\n: >%q\necho "fake polyzing $*"\n' "$marker" >"$work/build/polyzing"
chmod 0755 "$work/build/polyzing"

# release SITE [TAR_ARGS...]: a release laid out as the installer expects under its base URL. The
# tarballs are built with the given tar arguments (default: just the polyzing binary), and
# SHA256SUMS matches them, so only the archive's shape is under test.
release() {
  local site=$1 arch
  shift
  local dir=$site/releases/download/$version
  mkdir -p -- "$dir" "$site/raw/$version/docs"
  for arch in x86_64 aarch64; do
    if [ "$#" -eq 0 ]; then
      tar -czf "$dir/polyzing-linux-$arch.tar.gz" -C "$work/build" polyzing
    else
      tar -czf "$dir/polyzing-linux-$arch.tar.gz" "$@"
    fi
  done
  (cd -- "$dir" && sha256sum polyzing-linux-aarch64.tar.gz polyzing-linux-x86_64.tar.gz >SHA256SUMS)
  cp -- "$root/docs/polyzing.service" "$site/raw/$version/docs/polyzing.service"
}

good=$work/good
release "$good"

bad=$work/bad
release "$bad"
printf 'tampered' >>"$bad/releases/download/$version/polyzing-linux-x86_64.tar.gz"

noline=$work/noline
release "$noline"
sed -i '/x86_64/d' "$noline/releases/download/$version/SHA256SUMS"

# The asset's record with a tab and another name after it: awk's default split still sees the
# asset name as the second field.
tabbed=$work/tabbed
release "$tabbed"
sed -i 's/x86_64\.tar\.gz$/x86_64.tar.gz\tother/' "$tabbed/releases/download/$version/SHA256SUMS"

# A binary-mode record ("<sha256> *name"), which release.yml never writes.
starred=$work/starred
release "$starred"
sed -i 's/  polyzing-linux-x86_64/ *polyzing-linux-x86_64/' "$starred/releases/download/$version/SHA256SUMS"

# A NUL inside the asset's digest. bash drops NUL bytes from a command substitution, which would
# leave a valid-looking record if the file were read that way.
nul=$work/nul
release "$nul"
sed -i 's/^\(.\)\(.*  polyzing-linux-x86_64\.tar\.gz\)$/\1\x00\2/' "$nul/releases/download/$version/SHA256SUMS"
grep -qaP '\x00' "$nul/releases/download/$version/SHA256SUMS" || {
  echo "the NUL fixture has no NUL"
  exit 1
}

# The good record twice.
doubled=$work/doubled
release "$doubled"
doubled_line=$(grep x86_64 "$doubled/releases/download/$version/SHA256SUMS")
printf '%s\n' "$doubled_line" >>"$doubled/releases/download/$version/SHA256SUMS"

# Malformed archives, each with a matching SHA256SUMS.
mkdir -p -- "$work/shapes/dir/polyzing" "$work/shapes/link" "$work/shapes/extra"
cp -- "$work/build/polyzing" "$work/shapes/dir/polyzing/polyzing"
ln -s /bin/sh "$work/shapes/link/polyzing"
cp -- "$work/build/polyzing" "$work/shapes/extra/polyzing"
printf 'x' >"$work/shapes/extra/README"
release "$work/m-extra" -C "$work/shapes/extra" polyzing README
release "$work/m-dir" -C "$work/shapes/dir" polyzing
release "$work/m-link" -C "$work/shapes/link" polyzing
release "$work/m-dup" -C "$work/build" polyzing polyzing
release "$work/m-dot" -C "$work/build" ./polyzing
release "$work/m-up" -C "$work/build" --transform 's,^polyzing$,../polyzing,' polyzing

# Only the tools the installer needs, so a real gh, getent or systemctl on this host is never used.
fakebin=$work/bin
mkdir -p -- "$fakebin"
for tool in awk cat chmod cp dirname env gzip id install mkdir mktemp mv realpath rm sed sh \
  sha256sum stat tar timeout tr wc; do
  path=$(command -v "$tool") || {
    echo "missing tool for the test: $tool"
    exit 1
  }
  ln -s -- "$path" "$fakebin/$tool"
done
real_curl=$(command -v curl)
cat >"$fakebin/curl" <<EOF
#!/bin/sh
out="" url="" prev=""
for arg in "\$@"; do
  if [ "\$prev" = -o ]; then out=\$arg; fi
  url=\$arg
  prev=\$arg
done
case "\$url" in
  file://*) exec $(printf '%q' "$real_curl") "\$@" ;;
  https://github.com/Vayz0001/polyzing/releases/download/*)
    path=\$FAKE_SITE/releases/download/\${url#https://github.com/Vayz0001/polyzing/releases/download/} ;;
  https://raw.githubusercontent.com/Vayz0001/polyzing/*)
    path=\$FAKE_SITE/raw/\${url#https://raw.githubusercontent.com/Vayz0001/polyzing/} ;;
  *) path="" ;;
esac
if [ -z "\$FAKE_SITE" ] || [ -z "\$path" ]; then
  echo "blocked \$url" >>"\$FAKE_LOG"
  exit 7
fi
echo "curl \$*" >>"\$FAKE_LOG"
cat -- "\$path" >"\$out" || exit 22
EOF
cat >"$fakebin/uname" <<'EOF'
#!/bin/sh
case "$1" in
  -m) printf '%s\n' "$FAKE_ARCH" ;;
  -s) echo Linux ;;
  *) exit 1 ;;
esac
EOF
cat >"$fakebin/getconf" <<'EOF'
#!/bin/sh
[ "$1" = GNU_LIBC_VERSION ] && [ -n "$FAKE_GLIBC" ] || exit 1
echo "glibc $FAKE_GLIBC"
EOF
# getent reads $FAKE_PASSWD and $FAKE_GROUP, one entry each, or finds nothing (exit 2). A lookup
# fails with $FAKE_PASSWD_EXIT or $FAKE_GROUP_EXIT when set.
cat >"$fakebin/getent" <<'EOF'
#!/bin/sh
case "$1" in
  passwd) entry=$FAKE_PASSWD fail=$FAKE_PASSWD_EXIT ;;
  group) entry=$FAKE_GROUP fail=$FAKE_GROUP_EXIT ;;
  *) exit 1 ;;
esac
[ -z "$fail" ] || exit "$fail"
case "$entry" in
  "$2":*) printf '%s\n' "$entry" ;;
  *) exit 2 ;;
esac
EOF
cat >"$fakebin/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$FAKE_LOG"
EOF
chmod 0755 "$fakebin/curl" "$fakebin/uname" "$fakebin/getconf" "$fakebin/getent" "$fakebin/systemctl"

# Positive control: running a fixture binary, directly or from a release tarball, with the
# restricted PATH, leaves the marker. Without this, "never executed" would prove nothing.
rm -f -- "$marker"
env -i PATH="$fakebin" "$work/build/polyzing" >/dev/null
[ -e "$marker" ] || {
  echo "positive control failed: running the fixture binary left no marker"
  exit 1
}
rm -f -- "$marker"
mkdir -p -- "$work/control"
tar -xzf "$good/releases/download/$version/polyzing-linux-x86_64.tar.gz" -C "$work/control"
env -i PATH="$fakebin" "$work/control/polyzing" >/dev/null
[ -e "$marker" ] || {
  echo "positive control failed: running the released fixture binary left no marker"
  exit 1
}
rm -f -- "$marker"
echo "ok   positive control: running a fixture binary is detected"

# A gh that records its arguments and exits with $FAKE_GH_EXIT, on its own PATH entry.
ghbin=$work/ghbin
mkdir -p -- "$ghbin"
cat >"$ghbin/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >>"$FAKE_LOG"
exit "$FAKE_GH_EXIT"
EOF
chmod 0755 "$ghbin/gh"

# The same tools without timeout.
fakebin_no_timeout=$work/bin-no-timeout
mkdir -p -- "$fakebin_no_timeout"
for entry in "$fakebin"/*; do
  [ "${entry##*/}" = timeout ] || cp -P -- "$entry" "$fakebin_no_timeout/"
done

# A gh that never answers.
ghhang=$work/ghhang
mkdir -p -- "$ghhang"
cat >"$ghhang/gh" <<EOF
#!/bin/sh
exec $(printf '%q' "$(command -v sleep)") 60
EOF
chmod 0755 "$ghhang/gh"

# A gh that, while the installer waits on it, points the symlink $FAKE_RETARGET_LINK at
# $FAKE_RETARGET_TO, as someone racing the install might.
ghretarget=$work/ghretarget
mkdir -p -- "$ghretarget"
cat >"$ghretarget/gh" <<EOF
#!/bin/sh
exec $(printf '%q' "$(command -v ln)") -sfn -- "\$FAKE_RETARGET_TO" "\$FAKE_RETARGET_LINK"
EOF
chmod 0755 "$ghretarget/gh"

# run SITE ARCH EXTRA_PATH ARGS...: runs the installer in an empty environment with
# --test-base-url file://SITE (none when SITE is empty) and PATH EXTRA_PATH plus $RUN_BIN (default
# $fakebin). Output in $work/out, exit in $status.
run() {
  local site=$1 arch=$2 extra_path=$3
  shift 3
  local base=()
  if [ -n "$site" ]; then base=(--test-base-url "file://$site"); fi
  : >"$work/log"
  rm -f -- "$marker"
  env -i PATH="$extra_path${RUN_BIN:-$fakebin}" HOME="$work/home" TMPDIR="$tmp_root" FAKE_ARCH="$arch" \
    FAKE_LOG="$work/log" FAKE_GH_EXIT="${FAKE_GH_EXIT:-0}" FAKE_GLIBC="${FAKE_GLIBC-2.39}" \
    FAKE_PASSWD="${FAKE_PASSWD:-}" FAKE_GROUP="${FAKE_GROUP:-}" FAKE_SITE="${FAKE_SITE:-}" \
    FAKE_PASSWD_EXIT="${FAKE_PASSWD_EXIT:-}" FAKE_GROUP_EXIT="${FAKE_GROUP_EXIT:-}" \
    FAKE_RETARGET_LINK="${FAKE_RETARGET_LINK:-}" FAKE_RETARGET_TO="${FAKE_RETARGET_TO:-}" \
    POLYZING_INSTALL_BASE_URL="${POLYZING_INSTALL_BASE_URL:-}" \
    "$bash_bin" "$installer" "$@" "${base[@]}" </dev/null >"$work/out" 2>&1
  status=$?
}

has() { grep -qF -- "$1" "$work/out"; }
logged() { grep -qF -- "$1" "$work/log"; }
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
never_ran() { absent "$marker"; }
no_stage() { [ -z "$(find "$1" -name '.polyzing.*' -print -quit)" ]; }

# Each case below checks exit statuses itself and reports through verdict, so errexit is off.
set +e

# --- installs

prefix=$work/p-good
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && [ "$(stat -c %a "$prefix/bin/polyzing")" = 755 ] &&
  cmp -s "$prefix/bin/polyzing" "$work/build/polyzing" && no_stage "$prefix/bin" && never_ran &&
  has "installed PolyZing $version at $(realpath -m -- "$prefix/bin/polyzing")" &&
  has "attestation check skipped" &&
  has "--source-ref refs/tags/$version --deny-self-hosted-runners"
verdict "good checksum installs into the prefix (mode 0755), never executes the binary"

prefix=$work/p-arm
run "$good" aarch64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && has "polyzing-linux-aarch64.tar.gz" && never_ran
verdict "aarch64 installs the aarch64 tarball"

prefix=$work/p-again
mkdir -p -- "$prefix/bin"
chmod 0700 "$prefix/bin"
printf 'old' >"$prefix/bin/polyzing"
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && cmp -s "$prefix/bin/polyzing" "$work/build/polyzing" &&
  [ "$(stat -c %a "$prefix/bin")" = 700 ] && no_stage "$prefix/bin"
verdict "reinstall replaces the binary and leaves an existing bin directory's mode alone"

# --- glibc, checked without running the binary

prefix=$work/p-oldglibc
FAKE_GLIBC=2.31 run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && has "glibc 2.31 is older than the 2.39" && never_ran
verdict "an older glibc warns and never executes the binary"

prefix=$work/p-noglibc
FAKE_GLIBC="" run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && has "could not read the glibc version" && never_ran
verdict "an unknown glibc warns and never executes the binary"

# --- refusals that install nothing

prefix=$work/p-bad
run "$bad" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "checksum mismatch" && never_ran
verdict "bad checksum fails and installs nothing"

prefix=$work/p-noline
run "$noline" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "SHA256SUMS has no line for polyzing-linux-x86_64.tar.gz"
verdict "a SHA256SUMS without the asset's line fails and installs nothing"

prefix=$work/p-tabbed
run "$tabbed" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "SHA256SUMS contains bytes other than printable text"
verdict "a SHA256SUMS record with a tab and text after the asset name is refused"

prefix=$work/p-starred
run "$starred" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "SHA256SUMS line for polyzing-linux-x86_64.tar.gz is malformed"
verdict "a binary-mode SHA256SUMS record ('<sha256> *asset') is refused"

prefix=$work/p-nul
run "$nul" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "SHA256SUMS contains bytes other than printable text" &&
  never_ran
verdict "a SHA256SUMS with a NUL in the digest is refused"

prefix=$work/p-doubled
run "$doubled" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "SHA256SUMS has more than one line for polyzing-linux-x86_64.tar.gz"
verdict "a duplicated SHA256SUMS record is refused"

for shape in extra dir link dup dot up; do
  prefix=$work/p-m-$shape
  run "$work/m-$shape" x86_64 "" --version "$version" --prefix "$prefix" --yes
  [ "$status" -ne 0 ] && absent "$prefix" && has "must hold exactly one regular file named polyzing" &&
    never_ran && absent "$work/polyzing"
  verdict "malformed archive ($shape) is refused and installs nothing"
done

prefix=$work/p-arch
run "$good" mips64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "unsupported architecture: mips64"
verdict "unknown architecture fails"

prefix=$work/p-nover
run "$good" x86_64 "" --prefix "$prefix" --yes
[ "$status" -eq 2 ] && absent "$prefix" && has "--version is required" &&
  has "Download the installer, read it, then run it"
verdict "missing --version fails and, piped, explains how to download and read the script"

for tag in latest 1.2.3 v1.2 "v1.2.3/../x"; do
  run "$good" x86_64 "" --version "$tag" --prefix "$work/p-tag" --yes
  [ "$status" -ne 0 ] && absent "$work/p-tag" && has "not a release tag"
  verdict "version '$tag' is refused"
done

for option in --version=v9.9.9 --prefix="$work/p-eq" --test-base-url="file://$good"; do
  run "" x86_64 "" "$option" --yes
  [ "$status" -eq 2 ] && has "takes its value as the next argument" && ! logged "blocked" &&
    absent "$work/p-eq"
  verdict "${option%%=*}=VALUE is refused with a clear message"
done

prefix=$work/p-dry
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --dry-run
[ "$status" -eq 0 ] && absent "$prefix" && has "would run: mv -T -f --" &&
  has "dry run complete: nothing was changed" && never_ran
verdict "dry run prints the actions, changes nothing and never executes the binary"

prefix=$work/p-gh-fail
FAKE_GH_EXIT=1 run "$good" x86_64 "$ghbin:" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "attestation check failed" && logged "gh attestation verify"
verdict "attestation failure fails closed and installs nothing"

prefix=$work/p-gh-ok
FAKE_GH_EXIT=0 run "$good" x86_64 "$ghbin:" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && has "attestation ok" &&
  logged "polyzing-linux-x86_64.tar.gz --repo Vayz0001/polyzing" &&
  logged "--source-ref refs/tags/$version" && logged "--deny-self-hosted-runners" &&
  logged "--signer-workflow github.com/Vayz0001/polyzing/.github/workflows/release.yml"
verdict "a passing attestation check installs"

prefix=$work/p-gh-hang
run "$good" x86_64 "$ghhang:" --version "$version" --prefix "$prefix" --yes --test-gh-timeout 1
[ "$status" -ne 0 ] && absent "$prefix" && has "attestation check timed out after 1 s"
verdict "a gh that hangs times out and fails closed"

prefix=$work/p-gh-no-timeout
RUN_BIN=$fakebin_no_timeout run "$good" x86_64 "$ghbin:" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" && has "gh is installed but timeout is not" && ! logged "gh attestation"
verdict "with gh but without timeout it stops before running gh"

prefix=$work/p-no-gh-no-timeout
RUN_BIN=$fakebin_no_timeout run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -eq 0 ] && [ -x "$prefix/bin/polyzing" ] && has "attestation check skipped"
verdict "without gh, a missing timeout does not matter"

run "" x86_64 "" --version "$version" --prefix "$work/p-ghto" --yes --test-gh-timeout 1
[ "$status" -ne 0 ] && has "--test-gh-timeout needs --test-base-url" && ! logged "blocked"
verdict "--test-gh-timeout is refused outside test mode"

for bad_timeout in 0 abc 121 0120 1000 99999999999999999999 18446744073709551617; do
  run "$good" x86_64 "" --version "$version" --prefix "$work/p-ghto" --yes --test-gh-timeout "$bad_timeout"
  [ "$status" -ne 0 ] && has "--test-gh-timeout takes whole seconds from 1 to 120" && absent "$work/p-ghto"
  verdict "--test-gh-timeout $bad_timeout is refused"
done

# The prefix is a symlink that gh, run between download and install, points elsewhere: the install
# still goes where the prefix resolved when it was checked.
work_real=$(realpath -- "$work")
mkdir -p -- "$work/p-real" "$work/p-other"
ln -s -- "$work/p-real" "$work/p-alias"
FAKE_RETARGET_LINK=$work/p-alias FAKE_RETARGET_TO=$work/p-other \
  run "$good" x86_64 "$ghretarget:" --version "$version" --prefix "$work/p-alias" --yes
[ "$status" -eq 0 ] && [ -x "$work/p-real/bin/polyzing" ] && absent "$work/p-other/bin" &&
  [ "$(readlink -- "$work/p-alias")" = "$work/p-other" ] &&
  has "installed PolyZing $version at $work_real/p-real/bin/polyzing"
verdict "test mode installs at the destination it validated, though the prefix link moves"

if command -v setsid >/dev/null 2>&1; then
  prefix=$work/p-noyes
  rm -f -- "$marker"
  setsid -w env -i PATH="$fakebin" HOME="$work/home" TMPDIR="$tmp_root" FAKE_ARCH=x86_64 \
    FAKE_LOG="$work/log" FAKE_GLIBC=2.39 "$bash_bin" "$installer" --version "$version" \
    --prefix "$prefix" --test-base-url "file://$good" </dev/null >"$work/out" 2>&1
  status=$?
  [ "$status" -ne 0 ] && absent "$prefix" && has "no terminal to confirm on" && never_ran
  verdict "without --yes and without a terminal it refuses, installs nothing, never executes"
else
  echo "skip without --yes and without a terminal (no setsid)"
fi

# --- destination

prefix=$work/p-destdir
mkdir -p -- "$prefix/bin/polyzing"
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && [ -d "$prefix/bin/polyzing" ] && has "is not a regular file" && no_stage "$prefix/bin"
verdict "a directory at the destination is refused"

prefix=$work/p-destlink
mkdir -p -- "$prefix/bin" "$work/linked"
ln -s -- "$work/linked" "$prefix/bin/polyzing"
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && [ -L "$prefix/bin/polyzing" ] && has "is a symlink" &&
  [ -z "$(ls -A "$work/linked")" ] && no_stage "$prefix/bin"
verdict "a symlink at the destination is refused"

# --- test mode is explicit and narrow

prefix=$work/p-env
POLYZING_INSTALL_BASE_URL="file://$good" run "" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && absent "$prefix" &&
  logged "blocked https://github.com/Vayz0001/polyzing/releases/download/$version/polyzing-linux-x86_64.tar.gz"
verdict "an inherited POLYZING_INSTALL_BASE_URL does not change where the release comes from"

prefix=$work/p-http
env -i PATH="$fakebin" TMPDIR="$tmp_root" FAKE_ARCH=x86_64 FAKE_LOG="$work/log" "$bash_bin" "$installer" \
  --version "$version" --prefix "$prefix" --yes --test-base-url http://127.0.0.1:18000 </dev/null >"$work/out" 2>&1
status=$?
[ "$status" -ne 0 ] && absent "$prefix" && has "--test-base-url takes a file:/// URL only"
verdict "--test-base-url refuses anything but file:///"

run "$good" x86_64 "" --version "$version" --yes
[ "$status" -ne 0 ] && has "--test-base-url needs an explicit --prefix"
verdict "--test-base-url needs an explicit --prefix"

run "$good" x86_64 "" --version "$version" --prefix /opt/polyzing-test --yes
[ "$status" -ne 0 ] && has "--test-base-url needs a --prefix under $tmp_root"
verdict "--test-base-url refuses a prefix outside the temporary directory"

run "$good" x86_64 "" --version "$version" --prefix "$work/p-sdtest" --systemd --dry-run
[ "$status" -ne 0 ] && has "--test-base-url cannot be combined with --systemd" && absent "$work/p-sdtest"
verdict "--test-base-url refuses --systemd"

run "" x86_64 "" --version "$version" --prefix "$work/p-emptyurl" --yes --test-base-url ""
[ "$status" -ne 0 ] && has "--test-base-url takes a file:/// URL only" && ! logged "blocked" &&
  absent "$work/p-emptyurl"
verdict "an empty --test-base-url is refused, not taken as production"

ln -s /nonexistent-polyzing-install-test "$work/p-linkout"
run "$good" x86_64 "" --version "$version" --prefix "$work/p-linkout/sub" --yes
[ "$status" -ne 0 ] && has "resolves to /nonexistent-polyzing-install-test/sub/bin, outside"
verdict "--test-base-url refuses a prefix under the temporary directory that links elsewhere"

prefix=$work/p-binlink
mkdir -p -- "$prefix"
ln -s /nonexistent-polyzing-install-test "$prefix/bin"
run "$good" x86_64 "" --version "$version" --prefix "$prefix" --yes
[ "$status" -ne 0 ] && has "resolves to /nonexistent-polyzing-install-test, outside"
verdict "--test-base-url refuses a bin directory that links outside the temporary directory"

# --- --systemd preflight (no test mode, so every case must stop before any download)

if [ "$(id -u)" -ne 0 ]; then
  run "" x86_64 "" --version "$version" --systemd --yes
  [ "$status" -ne 0 ] && has "needs root" && [ ! -s "$work/log" ]
  verdict "--systemd without root fails and explains, before any download"
else
  echo "skip --systemd without root (running as root)"
fi

FAKE_PASSWD="polyzing:x:0:0::/var/lib/polyzing:/usr/sbin/nologin" FAKE_GROUP="polyzing:x:0:" \
  run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "is not a system account" && ! logged "blocked"
verdict "--systemd refuses an existing polyzing account with uid 0"

FAKE_PASSWD="polyzing:x:1500:1500::/home/polyzing:/usr/sbin/nologin" FAKE_GROUP="polyzing:x:1500:" \
  run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "is not a system account" && ! logged "blocked"
verdict "--systemd refuses an existing polyzing account outside the system range"

FAKE_PASSWD="polyzing:x:998:998::/var/lib/polyzing:/bin/bash" FAKE_GROUP="polyzing:x:998:" \
  run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "has a login shell" && ! logged "blocked"
verdict "--systemd refuses an existing polyzing account with a login shell"

FAKE_PASSWD="polyzing:x:998:100::/var/lib/polyzing:/usr/sbin/nologin" FAKE_GROUP="polyzing:x:998:" \
  run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "primary group is not polyzing" && ! logged "blocked"
verdict "--systemd refuses an existing polyzing account in another primary group"

FAKE_GROUP="polyzing:x:998:" run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "group polyzing exists without a polyzing user" && ! logged "blocked"
verdict "--systemd refuses a leftover polyzing group"

if absent /var/lib/polyzing; then
  FAKE_PASSWD="polyzing:x:998:998::/var/lib/polyzing:/usr/sbin/nologin" FAKE_GROUP="polyzing:x:998:" \
    run "" x86_64 "" --version "$version" --systemd --dry-run
  [ "$status" -ne 0 ] && has "polyzing is a system account" && logged "blocked https://github.com/"
  verdict "--systemd accepts a valid polyzing system account (then reaches the download)"

  run "" x86_64 "" --version "$version" --systemd --dry-run
  [ "$status" -ne 0 ] && has "would create the system user polyzing" && logged "blocked https://github.com/"
  verdict "--systemd plans to create a missing polyzing account (then reaches the download)"

  # The production URLs, served from the fixture release by the curl stand-in.
  FAKE_SITE=$good run "" x86_64 "" --version "$version" --systemd --dry-run
  [ "$status" -eq 0 ] && has "would run: useradd --system --user-group" &&
    has "would run: install -d -m 0700 -o polyzing -g polyzing -- /var/lib/polyzing" &&
    has "would run: install -m 0644 --" && has "/etc/systemd/system/polyzing.service" &&
    has "would run: systemctl daemon-reload" && has "would run: mv -T -f --" &&
    has "dry run complete: nothing was changed" && ! has "systemctl enable" &&
    ! logged "systemctl" && never_ran &&
    logged "curl -q --proto =https --proto-redir =https --location" &&
    logged "https://raw.githubusercontent.com/Vayz0001/polyzing/$version/docs/polyzing.service"
  verdict "--systemd --dry-run plans every step from the release, runs none and never enables"

  FAKE_SITE=$good run "" x86_64 "" --version "$version" --prefix "$work/p-sd" --systemd --dry-run
  [ "$status" -ne 0 ] && has "runs /usr/local/bin/polyzing, but this install puts the binary at $work/p-sd/bin/polyzing" &&
    absent "$work/p-sd"
  verdict "--systemd refuses a prefix the unit does not run"
else
  echo "skip --systemd account acceptance (/var/lib/polyzing exists on this host)"
fi

FAKE_PASSWD_EXIT=1 run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "cannot look up user polyzing" && ! logged "blocked"
verdict "--systemd aborts when the user lookup fails (not 'not found')"

FAKE_GROUP_EXIT=3 run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "cannot look up group polyzing" && ! logged "blocked"
verdict "--systemd aborts when the group lookup fails, user absent"

FAKE_PASSWD="polyzing:x:998:998::/var/lib/polyzing:/usr/sbin/nologin" FAKE_GROUP_EXIT=1 \
  run "" x86_64 "" --version "$version" --systemd --dry-run
[ "$status" -ne 0 ] && has "cannot look up group polyzing" && ! logged "blocked"
verdict "--systemd aborts when the group lookup fails, user present"

# --- the data directory check, called directly

# data_dir DIR USER GROUP: runs install.sh's check_data_dir, sourced, without running the installer.
cat >"$work/data_dir.sh" <<'EOF'
# shellcheck source=/dev/null
source "$1"
check_data_dir "$2" "$3" "$4"
EOF
data_dir() {
  env -i PATH="$fakebin" "$bash_bin" "$work/data_dir.sh" "$installer" "$1" "$2" "$3" \
    </dev/null >"$work/out" 2>&1
  status=$?
}
me=$(id -un)
my_group=$(id -gn)

mkdir -m 0700 -- "$work/data-ok"
data_dir "$work/data-ok" "$me" "$my_group"
[ "$status" -eq 0 ] && has "exists"
verdict "a data directory owned by the service user, mode 0700, is accepted"

data_dir "$work/data-missing" "$me" "$my_group"
[ "$status" -eq 0 ] && has "missing"
verdict "a missing data directory is accepted, to be created"

mkdir -m 0755 -- "$work/data-open"
data_dir "$work/data-open" "$me" "$my_group"
[ "$status" -ne 0 ] && has "mode 755, not 0700"
verdict "a data directory with mode 0755 is refused"

data_dir "$work/data-ok" nobody "$my_group"
[ "$status" -ne 0 ] && has "is owned by $me:$my_group, not nobody:$my_group"
verdict "a data directory owned by someone else is refused"

ln -s -- "$work/data-ok" "$work/data-link"
data_dir "$work/data-link" "$me" "$my_group"
[ "$status" -ne 0 ] && has "is a symlink"
verdict "a symlinked data directory is refused"

printf 'x' >"$work/data-file"
data_dir "$work/data-file" "$me" "$my_group"
[ "$status" -ne 0 ] && has "is not a directory"
verdict "a file at the data directory path is refused"

# --- staging, interrupted at the rename

# stage.sh INSTALLER DRY_RUN BINARY BIN_DIR DEST: runs install.sh's stage_binary, sourced, with the
# installer's traps, and interrupts it (SIGINT) just before the rename.
cat >"$work/stage.sh" <<'EOF'
# shellcheck source=/dev/null
source "$1"
dry_run=$2
trap cleanup EXIT
trap 'exit 130' INT
change() {
  if [ "$1" = mv ]; then kill -INT "$$"; fi
  if [ "$dry_run" = yes ]; then printf 'would run: %s\n' "$*"; else "$@"; fi
}
stage_binary "$3" "$4" "$5"
EOF
stage_run() {
  env -i PATH="$fakebin" "$bash_bin" "$work/stage.sh" "$installer" "$@" </dev/null >"$work/out" 2>&1
  status=$?
}

mkdir -p -- "$work/stage-dry"
printf 'not ours' >"$work/stage-dry/.polyzing.XXXXXXXX"
stage_run yes "$work/build/polyzing" "$work/stage-dry" "$work/stage-dry/polyzing"
[ "$status" -eq 130 ] && [ -e "$work/stage-dry/.polyzing.XXXXXXXX" ] && absent "$work/stage-dry/polyzing"
verdict "a dry run interrupted at the rename deletes no file it did not create"

mkdir -p -- "$work/stage-real"
printf 'not ours' >"$work/stage-real/.polyzing.XXXXXXXX"
stage_run no "$work/build/polyzing" "$work/stage-real" "$work/stage-real/polyzing"
[ "$status" -eq 130 ] && [ -e "$work/stage-real/.polyzing.XXXXXXXX" ] && absent "$work/stage-real/polyzing" &&
  [ "$(find "$work/stage-real" -name '.polyzing.*' | wc -l)" -eq 1 ]
verdict "an install interrupted at the rename removes its own staging file only"

run "$good" x86_64 "" -h
[ "$status" -eq 0 ] && has "Usage: install.sh --version vX.Y.Z" && has "not --version=v0.1.0"
verdict "-h prints the help"

if [ "$failures" -ne 0 ]; then
  printf '%s install.sh test(s) failed\n' "$failures"
  exit 1
fi
echo "all install.sh tests passed"
