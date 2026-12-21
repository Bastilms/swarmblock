#!/bin/sh
# Installs the pinned packaging tools (zig, cargo-zigbuild, cargo-deb, cargo-generate-rpm) and the
# system packages the build needs (protoc, cmake, clang, rpm, binutils). Idempotent.
#
# Usage: packaging/client/install-tools.sh [--system-only]
#   --system-only  install only the system packages (used by the test step, which needs rpm/binutils)
# Environment:
#   SWB_TOOLS_DIR  install prefix for the tools (default: /opt/swb-tools); bin/ is added to PATH
#
# Intended to run inside a container (the Woodpecker step or `make client-packages`), never on the
# host. Needs root for apt-get and network access to ziglang.org and crates.io.
set -eu

# Pinned versions. Change them only together with packaging/README.md.
ZIG_VERSION=0.15.2
# SHA-256 of the official zig tarballs of ZIG_VERSION. Source: https://ziglang.org/download/index.json
# (shasum of 0.15.2 x86_64-linux and aarch64-linux), cross-checked by downloading both tarballs and
# hashing them (they match). Change them only together with ZIG_VERSION.
ZIG_SHA256_X86_64=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239
ZIG_SHA256_AARCH64=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f
CARGO_ZIGBUILD_VERSION=0.25.1
CARGO_DEB_VERSION=3.8.0
CARGO_GENERATE_RPM_VERSION=0.21.1

TOOLS_DIR=${SWB_TOOLS_DIR:-/opt/swb-tools}
BIN_DIR=$TOOLS_DIR/bin

fail() {
    echo "install-tools: error: $*" >&2
    exit 1
}

# System packages: only installed when missing.
missing=""
for tool in protoc cmake clang rpm rpm2cpio cpio readelf; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
    echo "install-tools: installing system packages (missing:$missing)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends protobuf-compiler cmake clang rpm rpm2cpio cpio binutils
fi

if [ "${1:-}" = --system-only ]; then
    echo "install-tools: system packages present"
    exit 0
fi

# zig: official tarball, checked against the pinned SHA-256 above (not against a value fetched from the
# same host as the tarball).
ARCH=$(uname -m)
case "$ARCH" in
    x86_64) ZIG_SHA256=$ZIG_SHA256_X86_64 ;;
    aarch64) ZIG_SHA256=$ZIG_SHA256_AARCH64 ;;
    *) fail "unsupported host architecture for zig: $ARCH" ;;
esac
ZIG_DIR=$TOOLS_DIR/zig-$ZIG_VERSION-$ARCH
if [ ! -x "$ZIG_DIR/zig" ]; then
    dl=$(mktemp -d)
    trap 'rm -rf "$dl"' EXIT
    cd "$dl"
    curl -fsSL -o zig.tar.xz "https://ziglang.org/download/$ZIG_VERSION/zig-$ARCH-linux-$ZIG_VERSION.tar.xz"
    actual=$(sha256sum zig.tar.xz | cut -d' ' -f1)
    [ "$ZIG_SHA256" = "$actual" ] || fail "zig checksum mismatch (expected $ZIG_SHA256, got $actual)"
    mkdir -p "$ZIG_DIR"
    tar -xJf zig.tar.xz -C "$ZIG_DIR" --strip-components=1
    cd /
    rm -rf "$dl"
    trap - EXIT
fi
mkdir -p "$BIN_DIR"
ln -sf "$ZIG_DIR/zig" "$BIN_DIR/zig"

# Cargo tools: installed with --locked and an exact version, skipped when the pinned version exists.
have_version() {
    # $1 = binary, $2 = expected version
    command -v "$1" >/dev/null 2>&1 || return 1
    [ "$("$1" --version 2>/dev/null | awk '{print $2}')" = "$2" ]
}

PATH="$BIN_DIR:/usr/local/cargo/bin:$PATH"
export PATH
export CARGO_INSTALL_ROOT="$TOOLS_DIR"
export CARGO_TARGET_DIR="${SWB_TOOLS_TARGET_DIR:-/tmp/swb-tools-target}"

install_cargo_tool() {
    # $1 = crate, $2 = version, $3 = binary
    if have_version "$3" "$2"; then
        echo "install-tools: $3 $2 already installed"
    else
        echo "install-tools: installing $1 $2"
        cargo install --locked "$1" --version "$2"
    fi
}
install_cargo_tool cargo-zigbuild "$CARGO_ZIGBUILD_VERSION" cargo-zigbuild
install_cargo_tool cargo-deb "$CARGO_DEB_VERSION" cargo-deb
install_cargo_tool cargo-generate-rpm "$CARGO_GENERATE_RPM_VERSION" cargo-generate-rpm
rm -rf "$CARGO_TARGET_DIR"

zig version
cargo-zigbuild --version
cargo-deb --version
cargo-generate-rpm --version
