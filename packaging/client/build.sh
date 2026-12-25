#!/bin/sh
# Builds the swarmblock-client and swarmblockctl binaries for one Linux architecture and their .deb and
# .rpm packages (four files).
#
# With the argument darwin it builds only swarmblockctl for macOS, as plain static binaries (two files,
# no package): swarmblockctl_<VERSION>_darwin_arm64 and swarmblockctl_<VERSION>_darwin_amd64.
#
# Usage: packaging/client/build.sh <x86_64|aarch64|darwin> [output-dir]
#
# Output directory default: <repo>/dist/client-packages (git-ignored).
#
# Environment (all optional):
#   RELEASE_TAG   release tag such as v0.2.0; when set it must match packaging/VERSION
#
# The binaries are static (CGO_ENABLED=0): they need no C library, so there is no glibc floor. The .deb and
# the .rpm of each package carry the same binary bytes (test-packages.sh checks this). nfpm runs at a pinned version through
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

[ $# -ge 1 ] || fail "usage: build.sh <x86_64|aarch64|darwin> [output-dir]"
ARCH=$1
OUT=${2:-$ROOT/dist/client-packages}

case "$ARCH" in
    x86_64) DEB_ARCH=amd64 ;;
    aarch64) DEB_ARCH=arm64 ;;
    darwin) ;;
    *) fail "unsupported architecture: $ARCH (expected x86_64, aarch64 or darwin)" ;;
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

if [ "$ARCH" = darwin ]; then
    mkdir -p "$OUT"
    for mac_arch in arm64 amd64; do
        MAC_BIN="$OUT/swarmblockctl_${VERSION}_darwin_${mac_arch}"
        echo "build-client-packages: building swarmblockctl $VERSION for darwin/$mac_arch (static)"
        CGO_ENABLED=0 GOOS=darwin GOARCH=$mac_arch \
            go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$MAC_BIN" ./cmd/swarmblockctl
        [ -s "$MAC_BIN" ] || fail "binary not built: $MAC_BIN"
    done
    echo "build-client-packages: done"
    ls -l "$OUT"/swarmblockctl_*_darwin_*
    exit 0
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/swarmblock-client"
CTL_BIN="$WORK/swarmblockctl"

echo "build-client-packages: building swarmblock-client and swarmblockctl $VERSION for linux/$DEB_ARCH (static)"
CGO_ENABLED=0 GOOS=linux GOARCH=$DEB_ARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$BIN" ./cmd/swarmblock-client
CGO_ENABLED=0 GOOS=linux GOARCH=$DEB_ARCH \
    go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o "$CTL_BIN" ./cmd/swarmblockctl
[ -x "$BIN" ] || fail "binary not built: $BIN"
[ -x "$CTL_BIN" ] || fail "binary not built: $CTL_BIN"

mkdir -p "$OUT"

# package NAME CONFIG-DIR BINARY: the .deb and the .rpm of one package from packaging/<CONFIG-DIR>/nfpm.yaml.
package() {
    name=$1
    dir=$2
    bin=$3
    DEB_OUT="$OUT/${name}_${VERSION}-1_${DEB_ARCH}.deb"
    RPM_OUT="$OUT/${name}-${VERSION}-1.${ARCH}.rpm"
    rm -f "$DEB_OUT" "$RPM_OUT"

    # nfpm does not expand environment variables in its configuration: fill the placeholders here.
    CONF="$WORK/$name-nfpm.yaml"
    sed -e "s|@VERSION@|$VERSION|" -e "s|@ARCH@|$DEB_ARCH|" -e "s|@BINARY@|$bin|" \
        "packaging/$dir/nfpm.yaml" > "$CONF"

    echo "build-client-packages: creating $DEB_OUT"
    go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@$NFPM_VERSION" package \
        --config "$CONF" --packager deb --target "$DEB_OUT"
    echo "build-client-packages: creating $RPM_OUT"
    go run "github.com/goreleaser/nfpm/v2/cmd/nfpm@$NFPM_VERSION" package \
        --config "$CONF" --packager rpm --target "$RPM_OUT"

    [ -s "$DEB_OUT" ] || fail "missing package: $DEB_OUT"
    [ -s "$RPM_OUT" ] || fail "missing package: $RPM_OUT"
}

package swarmblock-client client "$BIN"
package swarmblockctl ctl "$CTL_BIN"
echo "build-client-packages: done"
ls -l "$OUT"/swarmblock-client_* "$OUT"/swarmblock-client-* "$OUT"/swarmblockctl_* "$OUT"/swarmblockctl-*
