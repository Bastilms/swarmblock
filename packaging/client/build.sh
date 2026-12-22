#!/bin/sh
# Builds the swarmblock-client binary for one Linux architecture and its .deb and .rpm packages.
#
# Usage: packaging/client/build.sh <x86_64|aarch64> [output-dir]
#
# Output directory default: <repo>/dist/client-packages (git-ignored).
#
# Environment (all optional):
#   RELEASE_TAG   release tag such as v0.2.0; when set it must match packaging/VERSION
#
# The binary is static (CGO_ENABLED=0): it needs no C library, so there is no glibc floor. Both packages
# carry the same binary bytes (test-packages.sh checks this). nfpm runs at a pinned version through
# `go run`, so it does not enter go.mod.
set -eu

# Pinned package tool. Change it only together with packaging/README.md.
NFPM_VERSION=v2.49.2

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

fail() {
    echo "build-client-packages: error: $*" >&2
    exit 1
}

[ $# -ge 1 ] || fail "usage: build.sh <x86_64|aarch64> [output-dir]"
ARCH=$1
OUT=${2:-$ROOT/dist/client-packages}

case "$ARCH" in
    x86_64) DEB_ARCH=amd64 ;;
    aarch64) DEB_ARCH=arm64 ;;
    *) fail "unsupported architecture: $ARCH (expected x86_64 or aarch64)" ;;
esac

VERSION=$(tr -d ' \n' < "$ROOT/packaging/VERSION")
printf '%s\n' "$VERSION" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' \
    || fail "packaging/VERSION must be MAJOR.MINOR.PATCH (got: '$VERSION')"

if [ -n "${RELEASE_TAG:-}" ]; then
    case "$RELEASE_TAG" in
        v*) ;;
        *) fail "release tag must start with 'v' (got: $RELEASE_TAG)" ;;
    esac
    if [ "${RELEASE_TAG#v}" != "$VERSION" ]; then
        fail "tag $RELEASE_TAG does not match packaging/VERSION $VERSION"
    fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/swarmblock-client"

echo "build-client-packages: building swarmblock-client $VERSION for linux/$DEB_ARCH (static)"
CGO_ENABLED=0 GOOS=linux GOARCH=$DEB_ARCH \
    go build -trimpath -ldflags='-s -w' -o "$BIN" ./cmd/swarmblock-client
[ -x "$BIN" ] || fail "binary not built: $BIN"

mkdir -p "$OUT"
DEB_OUT="$OUT/swarmblock-client_${VERSION}-1_${DEB_ARCH}.deb"
RPM_OUT="$OUT/swarmblock-client-${VERSION}-1.${ARCH}.rpm"
rm -f "$DEB_OUT" "$RPM_OUT"

# nfpm does not expand environment variables in its configuration: fill the placeholders here.
CONF="$WORK/nfpm.yaml"
sed -e "s|@VERSION@|$VERSION|" -e "s|@ARCH@|$DEB_ARCH|" -e "s|@BINARY@|$BIN|" \
    packaging/client/nfpm.yaml > "$CONF"

echo "build-client-packages: creating $DEB_OUT"
go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@$NFPM_VERSION" package \
    --config "$CONF" --packager deb --target "$DEB_OUT"
echo "build-client-packages: creating $RPM_OUT"
go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@$NFPM_VERSION" package \
    --config "$CONF" --packager rpm --target "$RPM_OUT"

[ -s "$DEB_OUT" ] || fail "missing package: $DEB_OUT"
[ -s "$RPM_OUT" ] || fail "missing package: $RPM_OUT"
echo "build-client-packages: done"
ls -l "$DEB_OUT" "$RPM_OUT"
