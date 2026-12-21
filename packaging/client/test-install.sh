#!/bin/sh
# Install tests of the swarmblock-client packages in clean containers:
#   .deb in debian:12-slim, .rpm in rockylinux:9.
# Each format runs twice: with and without the group `docker` (the install must succeed and add no
# membership in either case).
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

# Exactly one package of each format for this architecture.
set -- "$DIST"/swarmblock-client_*_"$DEB_ARCH".deb
[ -e "$1" ] && [ $# -eq 1 ] || fail "expected exactly one .deb for $DEB_ARCH in $DIST"
DEB_NAME=$(basename "$1")
set -- "$DIST"/swarmblock-client-*-1."$ARCH".rpm
[ -e "$1" ] && [ $# -eq 1 ] || fail "expected exactly one .rpm for $ARCH in $DIST"
RPM_NAME=$(basename "$1")

for group in with-docker-group without-docker-group; do
    echo "test-install: deb ($DEB_NAME) in debian:12-slim, $group"
    docker run --rm --name swb-pkg-deb-test \
        -v "$DIST":/pkgs:ro -v "$HERE/tests":/tests:ro \
        debian:12-slim sh /tests/deb-install.sh "/pkgs/$DEB_NAME" "$group" \
        || fail "deb install test ($group) failed"
    echo "test-install: ok: deb install test ($group)"

    echo "test-install: rpm ($RPM_NAME) in rockylinux:9, $group"
    docker run --rm --name swb-pkg-rpm-test \
        -v "$DIST":/pkgs:ro -v "$HERE/tests":/tests:ro \
        rockylinux:9 sh /tests/rpm-install.sh "/pkgs/$RPM_NAME" "$group" \
        || fail "rpm install test ($group) failed"
    echo "test-install: ok: rpm install test ($group)"
done
echo "test-install: all install tests passed for $ARCH"
