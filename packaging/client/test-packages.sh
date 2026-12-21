#!/bin/sh
# Tests the swarmblock-client packages of one architecture.
#
# Static checks (always, need dpkg-deb, rpm, readelf, dpkg-deb -x):
#   - control metadata of the .deb and the header/requires of the .rpm,
#   - the exact package contents (no live /etc/swarmblock configuration is shipped),
#   - ELF machine type of the binary,
#   - highest GLIBC symbol version of the binary (must be <= 2.28),
#   - the binary inside the .deb and the .rpm is byte-identical (same MD5).
#
# The container install tests are in test-install.sh (they need only the docker CLI).
#
# Usage: packaging/client/test-packages.sh <dist-dir> <x86_64|aarch64>
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

fail() {
    echo "test-client-packages: FAIL: $*" >&2
    exit 1
}

pass() {
    echo "test-client-packages: ok: $*"
}

[ $# -eq 2 ] || fail "usage: test-packages.sh <dist-dir> <x86_64|aarch64>"
DIST=$(cd "$1" 2>/dev/null && pwd) || fail "dist directory not found: $1"
ARCH=$2

case "$ARCH" in
    x86_64)
        DEB_ARCH=amd64
        MACHINE='X86-64'
        ;;
    aarch64)
        DEB_ARCH=arm64
        MACHINE='AArch64'
        ;;
    *)
        fail "unsupported architecture: $ARCH"
        ;;
esac

# Version from the crate, same as the build.
VERSION=$(cd "$ROOT" && cargo pkgid -p swarmblock-client 2>/dev/null | sed 's/.*[#@]//') \
    || fail "cargo pkgid failed"
case "$VERSION" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "could not read the crate version (got: '$VERSION')" ;;
esac

DEB="$DIST/swarmblock-client_${VERSION}-1_${DEB_ARCH}.deb"
RPM="$DIST/swarmblock-client-${VERSION}-1.${ARCH}.rpm"
[ -s "$DEB" ] || fail "missing $DEB"
[ -s "$RPM" ] || fail "missing $RPM"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# --- .deb: metadata and contents ---------------------------------------------------------------
pkg=$(dpkg-deb -f "$DEB" Package)
[ "$pkg" = swarmblock-client ] || fail "deb Package is '$pkg'"
deb_arch=$(dpkg-deb -f "$DEB" Architecture)
[ "$deb_arch" = "$DEB_ARCH" ] || fail "deb Architecture is '$deb_arch', expected $DEB_ARCH"
deb_version=$(dpkg-deb -f "$DEB" Version)
[ "$deb_version" = "${VERSION}-1" ] || fail "deb Version is '$deb_version'"
deb_depends=$(dpkg-deb -f "$DEB" Depends)
case "$deb_depends" in
    *systemd*) ;;
    *) fail "deb Depends does not contain systemd: '$deb_depends'" ;;
esac
pass "deb metadata: $pkg $deb_version $deb_arch; Depends: $deb_depends"
dpkg-deb -f "$DEB" Recommends 2>/dev/null | sed 's/^/  deb Recommends: /' || true

dpkg-deb -c "$DEB" | awk '{print $6}' | sed 's|^\./|/|' | grep -v '/$' | sort > "$WORK/deb-files.txt"
cat > "$WORK/expected-files.txt" <<'EOF'
/usr/bin/swarmblock-client
/usr/lib/systemd/system/swarmblock-docker-reader.service
/usr/lib/systemd/system/swarmblock-enforcer.service
/usr/lib/systemd/system/swarmblockd.service
/usr/lib/sysusers.d/swarmblock.conf
/usr/lib/tmpfiles.d/swarmblock.conf
/usr/share/doc/swarmblock-client/LICENSE-APACHE
/usr/share/doc/swarmblock-client/LICENSE-MIT
/usr/share/doc/swarmblock-client/examples/client.toml
/usr/share/doc/swarmblock-client/examples/enforcer.toml
EOF
# Regular files in the deb that are not in the expected list (e.g. copyright, changelog) are reported.
comm -13 "$WORK/expected-files.txt" "$WORK/deb-files.txt" | while read -r extra; do
    case "$extra" in
        /usr/share/doc/swarmblock-client/copyright|/usr/share/doc/swarmblock-client/changelog.Debian.gz) ;;
        *) echo "test-client-packages: unexpected extra file in deb: $extra" >&2; touch "$WORK/extra-failed" ;;
    esac
done
[ ! -e "$WORK/extra-failed" ] || fail "unexpected files in the deb (see above)"
comm -23 "$WORK/expected-files.txt" "$WORK/deb-files.txt" > "$WORK/missing.txt"
[ ! -s "$WORK/missing.txt" ] || fail "files missing from the deb: $(cat "$WORK/missing.txt" | tr '\n' ' ')"
if grep -q '^/etc/' "$WORK/deb-files.txt"; then
    fail "the deb ships files below /etc: $(grep '^/etc/' "$WORK/deb-files.txt" | tr '\n' ' ')"
fi
pass "deb file list: $(wc -l < "$WORK/expected-files.txt") expected files present, nothing below /etc"

# --- .rpm: metadata, contents and requires -------------------------------------------------
rpm_name=$(rpm -qp --queryformat '%{NAME}' "$RPM")
[ "$rpm_name" = swarmblock-client ] || fail "rpm Name is '$rpm_name'"
rpm_arch=$(rpm -qp --queryformat '%{ARCH}' "$RPM")
[ "$rpm_arch" = "$ARCH" ] || fail "rpm Architecture is '$rpm_arch', expected $ARCH"
rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$RPM" | sed 's/^/  rpm: /'
rpm -qpR "$RPM" | grep -i 'systemd\|nftables' | sed 's/^/  rpm requires\/recommends: /' || true
rpm -qpR "$RPM" | grep -qx 'glibc >= 2.28' || fail "the rpm does not require glibc >= 2.28"
# The package must install without Docker: no hard requirement on the group docker in either format.
if rpm -qpR "$RPM" | grep -q '^group(docker)'; then
    fail "the rpm requires group(docker); the package must install without Docker"
fi
case "$deb_depends" in
    *docker*) fail "the deb depends on docker: '$deb_depends'" ;;
esac
rpm -qpl "$RPM" | grep '^/etc/' > "$WORK/rpm-etc.txt" || true
[ ! -s "$WORK/rpm-etc.txt" ] || fail "the rpm ships files below /etc: $(cat "$WORK/rpm-etc.txt" | tr '\n' ' ')"
rpm -qpl "$RPM" | sort > "$WORK/rpm-files.txt"
while read -r path; do
    grep -qx "$path" "$WORK/rpm-files.txt" || fail "file missing from the rpm: $path"
done < "$WORK/expected-files.txt"
pass "rpm file list: all expected files present, nothing below /etc"

# --- binary: ELF, glibc, identity between formats -----------------------------------------
dpkg-deb -x "$DEB" "$WORK/deb-root"
BIN="$WORK/deb-root/usr/bin/swarmblock-client"
[ -x "$BIN" ] || fail "binary not executable in deb"
machine=$(readelf -h "$BIN" | sed -n 's/.*Machine: *//p')
case "$machine" in
    *"$MACHINE"*) pass "ELF machine: $machine" ;;
    *) fail "ELF machine is '$machine', expected $MACHINE" ;;
esac

max_glibc=$(readelf -W --dyn-syms "$BIN" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' | sort -V | tail -1)
[ -n "$max_glibc" ] || fail "no GLIBC symbol versions found (is the binary static or stripped of dynamic symbols?)"
highest=$(printf '%s\n2.28\n' "$max_glibc" | sort -V | tail -1)
[ "$highest" = 2.28 ] || fail "highest GLIBC symbol version is $max_glibc (must be <= 2.28)"
pass "highest GLIBC symbol version: $max_glibc (<= 2.28)"

echo "  NEEDED: $(readelf -d "$BIN" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | tr '\n' ' ')"

deb_md5=$(md5sum "$BIN" | cut -d' ' -f1)
mkdir -p "$WORK/rpm-root"
(cd "$WORK/rpm-root" && rpm2cpio "$RPM" | cpio -idm --quiet) || fail "could not unpack the rpm payload"
rpm_bin="$WORK/rpm-root/usr/bin/swarmblock-client"
[ -f "$rpm_bin" ] || fail "binary not found in the rpm payload"
rpm_md5=$(md5sum "$rpm_bin" | cut -d' ' -f1)
[ "$deb_md5" = "$rpm_md5" ] || fail "binary differs between deb ($deb_md5) and rpm ($rpm_md5)"
pass "binary identical in deb and rpm (md5 $deb_md5)"

"$BIN" --version >/dev/null 2>&1 && pass "swarmblock-client --version runs on this host" || echo "  note: binary is for $MACHINE, not run on this host"

echo "test-client-packages: static checks passed for $ARCH (container install tests: see test-install.sh)"
