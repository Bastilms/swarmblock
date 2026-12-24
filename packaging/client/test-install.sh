#!/bin/sh
# Install tests of the swarmblock-client and swarmblockctl packages in clean containers:
#   .deb in debian:12-slim, debian:13-slim, ubuntu:24.04 and ubuntu:26.04,
#   .rpm in rockylinux:9.
# Per system, three containers run at the same time (one system after the other):
#   - client and swarmblockctl installed together, with the group `docker` (no membership is added),
#   - the same without the group `docker` (the install must succeed and add no membership either way),
#   - swarmblockctl alone (no client files, no client users).
# Each container runs `swarmblockctl --help` and removes the packages again.
#
# Needs only the docker CLI and a daemon, so it runs on the host (as `make client-packages-install-test`)
# or in any CI step with Docker access. Packages are installed natively, so only packages of the
# host architecture are tested; the others are reported as skipped.
#
# Usage: packaging/client/test-install.sh <dist-dir> <x86_64|aarch64>
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)

fail() {
    echo "test-install: FAIL: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: test-install.sh <dist-dir> <x86_64|aarch64>"
DIST=$(cd "$1" 2>/dev/null && pwd) || fail "dist directory not found: $1"
ARCH=$2

case "$ARCH" in
    x86_64) DEB_ARCH=amd64 ;;
    aarch64) DEB_ARCH=arm64 ;;
    *) fail "unsupported architecture: $ARCH" ;;
esac

command -v docker >/dev/null 2>&1 || fail "docker CLI not found"

# Map the host architecture name (macOS reports arm64) to the package architecture.
HOST_ARCH=$(uname -m)
case "$HOST_ARCH" in
    arm64|aarch64) HOST_ARCH=aarch64 ;;
    x86_64|amd64) HOST_ARCH=x86_64 ;;
esac
if [ "$HOST_ARCH" != "$ARCH" ]; then
    echo "test-install: SKIPPED: $ARCH packages are not installed natively on this $HOST_ARCH host"
    exit 0
fi

# The packages of the version in packaging/VERSION (the dist directory may hold older builds).
VERSION=$(tr -d ' \n' < "$HERE/../VERSION")
DEB_CLIENT="swarmblock-client_${VERSION}-1_${DEB_ARCH}.deb"
DEB_CTL="swarmblockctl_${VERSION}-1_${DEB_ARCH}.deb"
RPM_CLIENT="swarmblock-client-${VERSION}-1.${ARCH}.rpm"
RPM_CTL="swarmblockctl-${VERSION}-1.${ARCH}.rpm"
for name in "$DEB_CLIENT" "$DEB_CTL" "$RPM_CLIENT" "$RPM_CTL"; do
    [ -s "$DIST/$name" ] || fail "missing $name in $DIST"
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
FAILED=0

# run_modes IMAGE SCRIPT CLIENT-PKG CTL-PKG: the three install modes of one system, at the same time.
run_modes() {
    image=$1
    script=$2
    client=$3
    ctl=$4
    kind=${script%-install.sh}
    tag=$(printf '%s' "$image" | tr ':.' '--')
    started=""
    for mode in with-docker-group without-docker-group ctl-only; do
        name="swb-pkg-$kind-$tag-$mode"
        docker run --rm --name "$name" \
            -v "$DIST":/pkgs:ro -v "$HERE/tests":/tests:ro -e "SWB_EXPECTED_VERSION=$VERSION" \
            "$image" sh "/tests/$script" "/pkgs/$client" "/pkgs/$ctl" "$mode" \
            >"$WORK/$name.log" 2>&1 &
        started="$started $!:$name"
    done
    for job in $started; do
        pid=${job%%:*}
        name=${job#*:}
        rc=0
        wait "$pid" || rc=$?
        cat "$WORK/$name.log"
        if [ "$rc" -eq 0 ]; then
            echo "test-install: ok: $name"
        else
            echo "test-install: FAIL: $name" >&2
            FAILED=1
        fi
    done
}

for image in debian:12-slim debian:13-slim ubuntu:24.04 ubuntu:26.04; do
    echo "test-install: deb ($DEB_CLIENT, $DEB_CTL) in $image"
    run_modes "$image" deb-install.sh "$DEB_CLIENT" "$DEB_CTL"
done

echo "test-install: rpm ($RPM_CLIENT, $RPM_CTL) in rockylinux:9"
run_modes rockylinux:9 rpm-install.sh "$RPM_CLIENT" "$RPM_CTL"

[ "$FAILED" -eq 0 ] || fail "install tests failed for $ARCH (see the FAIL lines above)"
echo "test-install: all install tests passed for $ARCH"
