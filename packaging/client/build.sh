#!/bin/sh
# Builds the swarmblock-client binary for one Linux architecture and its .deb and .rpm packages.
#
# Usage: packaging/client/build.sh <x86_64|aarch64> [output-dir]
#
# Output directory default: <repo>/dist/client-packages (git-ignored).
#
# Environment (all optional):
#   RELEASE_TAG        release tag such as v0.1.0; when set it must match the crate version
#   CARGO_TARGET_DIR   cargo target directory (default: <repo>/target)
#   SWB_TOOLS_DIR      prefix of the tools installed by install-tools.sh (added to PATH)
#   SWB_SKIP_BUILD=1   only package an existing release binary
#
# glibc minimum: 2.28 (the `.2.28` suffix of the zig target), same as the release workflow.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

fail() {
    echo "build-client-packages: error: $*" >&2
    exit 1
}

if [ $# -lt 1 ]; then
    fail "usage: build.sh <x86_64|aarch64> [output-dir]"
fi
ARCH=$1
OUT=${2:-$ROOT/dist/client-packages}

case "$ARCH" in
    x86_64)
        TRIPLE=x86_64-unknown-linux-gnu
        DEB_ARCH=amd64
        ;;
    aarch64)
        TRIPLE=aarch64-unknown-linux-gnu
        DEB_ARCH=arm64
        ;;
    *)
        fail "unsupported architecture: $ARCH (expected x86_64 or aarch64)"
        ;;
esac

if [ -n "${SWB_TOOLS_DIR:-}" ]; then
    PATH="$SWB_TOOLS_DIR/bin:$PATH"
    export PATH
fi
TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/target}
export CARGO_TARGET_DIR="$TARGET_DIR"

for tool in cargo cargo-zigbuild zig cargo-deb cargo-generate-rpm; do
    command -v "$tool" >/dev/null 2>&1 || fail "missing tool: $tool (run packaging/client/install-tools.sh)"
done

# Version from the crate (workspace version). `cargo pkgid` prints ...#<name>@<version> or ...#<version>.
VERSION=$(cargo pkgid -p swarmblock-client | sed 's/.*[#@]//')
case "$VERSION" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "could not read the crate version (got: '$VERSION')" ;;
esac

if [ -n "${RELEASE_TAG:-}" ]; then
    case "$RELEASE_TAG" in
        v*) ;;
        *) fail "release tag must start with 'v' (got: $RELEASE_TAG)" ;;
    esac
    if [ "${RELEASE_TAG#v}" != "$VERSION" ]; then
        fail "tag $RELEASE_TAG does not match the crate version $VERSION"
    fi
fi

if [ "${SWB_SKIP_BUILD:-0}" != 1 ]; then
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "$TRIPLE" >/dev/null
    fi
    echo "build-client-packages: building swarmblock-client $VERSION for $TRIPLE (glibc 2.28)"
    CARGO_PROFILE_RELEASE_STRIP=symbols \
        cargo zigbuild --release --locked --target "$TRIPLE.2.28" -p swarmblock-client
fi

BIN="$TARGET_DIR/$TRIPLE/release/swarmblock-client"
[ -x "$BIN" ] || fail "binary not found: $BIN"

mkdir -p "$OUT"
DEB_OUT="$OUT/swarmblock-client_${VERSION}-1_${DEB_ARCH}.deb"
RPM_OUT="$OUT/swarmblock-client-${VERSION}-1.${ARCH}.rpm"
rm -f "$DEB_OUT" "$RPM_OUT"

# --no-strip: the binary is already stripped by the build (CARGO_PROFILE_RELEASE_STRIP=symbols), and this
# keeps the .deb binary byte-identical to the .rpm binary (checked by test-packages.sh).
echo "build-client-packages: creating $DEB_OUT"
cargo deb --no-build --no-strip --target "$TRIPLE" -p swarmblock-client --output "$DEB_OUT"

# --auto-req disabled: the requirements are declared in Cargo.toml (glibc, systemd). The automatic scanners
# depend on the build host: the builtin one runs the host's ldd, which cannot read binaries of another
# architecture, and find-requires adds a hard group(docker) requirement from sysusers.d/swarmblock.conf.
# The package must install without Docker (the install script does not need the group docker).
echo "build-client-packages: creating $RPM_OUT"
cargo generate-rpm -p crates/swarmblock-client --target "$TRIPLE" --target-dir "$TARGET_DIR" \
    --auto-req disabled -o "$RPM_OUT"

[ -s "$DEB_OUT" ] || fail "missing package: $DEB_OUT"
[ -s "$RPM_OUT" ] || fail "missing package: $RPM_OUT"
echo "build-client-packages: done"
ls -l "$DEB_OUT" "$RPM_OUT"
