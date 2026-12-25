#!/bin/sh
# Tests the swarmblock-client and swarmblockctl packages of one architecture.
#
# Static checks (always, need dpkg-deb, rpm, rpm2cpio, readelf), for each package:
#   - control metadata of the .deb and the header/requires of the .rpm,
#   - the exact package contents (no live /etc/swarmblock configuration is shipped),
#   - the binary is static: no program interpreter and no shared library,
#   - ELF machine type of the binary,
#   - the binary inside the .deb and the .rpm is byte-identical (same MD5),
#   - the metadata (maintainer, homepage, version, license) is the same in both packages.
#
# The container install tests are in test-install.sh (they need only the docker CLI).
#
# With the architecture darwin it checks the two macOS binaries of swarmblockctl instead (no package): they
# exist, are 64-bit Mach-O files for the right CPU, are built for darwin/<arch> with CGO_ENABLED=0 (go version -m
# reads these build settings from a binary of any platform) and contain the version string.
#
# Usage: packaging/client/test-packages.sh <dist-dir> <x86_64|aarch64|darwin>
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
    darwin)
        ;;
    *)
        fail "unsupported architecture: $ARCH"
        ;;
esac

VERSION=$(tr -d ' \n' < "$ROOT/packaging/VERSION")
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail "packaging/VERSION is not MAJOR.MINOR.PATCH"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [ "$ARCH" = darwin ]; then
    for mac_arch in arm64 amd64; do
        BIN="$DIST/swarmblockctl_${VERSION}_darwin_${mac_arch}"
        [ -s "$BIN" ] || fail "missing $BIN"
        # Mach-O 64-bit little-endian magic, then cputype: ARM64 0x0100000c, X86_64 0x01000007.
        case "$mac_arch" in
            arm64) WANT_CPU='0c 00 00 01' ;;
            amd64) WANT_CPU='07 00 00 01' ;;
        esac
        head_bytes=$(od -An -tx1 -N8 "$BIN" | tr -s ' ' | sed 's/^ //')
        [ "$head_bytes" = "cf fa ed fe $WANT_CPU" ] \
            || fail "$BIN is not a 64-bit Mach-O file for darwin/$mac_arch (first bytes: $head_bytes)"
        built=$(go version -m "$BIN") || fail "go version -m failed for $BIN"
        printf '%s\n' "$built" | grep -Fqx "	build	GOOS=darwin" || fail "$BIN is not built for GOOS=darwin"
        printf '%s\n' "$built" | grep -Fqx "	build	GOARCH=$mac_arch" || fail "$BIN is not built for GOARCH=$mac_arch"
        printf '%s\n' "$built" | grep -Fqx "	build	CGO_ENABLED=0" || fail "$BIN is not built with CGO_ENABLED=0"
        # The -X value is stored in the binary as a string; go version -m does not list it. A build without
        # -X contains no "$VERSION" string, so this check fails for a missing version.
        grep -aqF -- "$VERSION" "$BIN" || fail "$BIN does not contain the version string $VERSION"
        pass "$(basename "$BIN"): Mach-O for darwin/$mac_arch, static build, version $VERSION"
    done
    echo "test-client-packages: static checks passed for darwin (swarmblockctl binaries, no package)"
    exit 0
fi

# check_package PKG: all static checks of one package (.deb and .rpm of PKG for this architecture).
# Expected contents are read from $WORK/expected-PKG.txt, written by the caller.
check_package() {
    PKG=$1
    DEB="$DIST/${PKG}_${VERSION}-1_${DEB_ARCH}.deb"
    RPM="$DIST/${PKG}-${VERSION}-1.${ARCH}.rpm"
    EXPECTED="$WORK/expected-$PKG.txt"
    [ -s "$DEB" ] || fail "missing $DEB"
    [ -s "$RPM" ] || fail "missing $RPM"

    # --- .deb: metadata and contents -----------------------------------------------------------
    pkg=$(dpkg-deb -f "$DEB" Package)
    [ "$pkg" = "$PKG" ] || fail "deb Package is '$pkg', expected $PKG"
    deb_arch=$(dpkg-deb -f "$DEB" Architecture)
    [ "$deb_arch" = "$DEB_ARCH" ] || fail "deb Architecture is '$deb_arch', expected $DEB_ARCH"
    deb_version=$(dpkg-deb -f "$DEB" Version)
    [ "$deb_version" = "${VERSION}-1" ] || fail "deb Version is '$deb_version'"
    deb_depends=$(dpkg-deb -f "$DEB" Depends)
    case "$PKG" in
        swarmblock-client)
            case "$deb_depends" in
                *systemd*) ;;
                *) fail "deb Depends does not contain systemd: '$deb_depends'" ;;
            esac
            ;;
        swarmblockctl)
            [ -z "$deb_depends" ] || fail "deb Depends must be empty for swarmblockctl: '$deb_depends'"
            ;;
    esac
    case "$deb_depends" in
        *docker*) fail "the deb depends on docker: '$deb_depends'" ;;
    esac
    pass "$PKG deb metadata: $pkg $deb_version $deb_arch; Depends: ${deb_depends:-none}"
    recommends=$(dpkg-deb -f "$DEB" Recommends 2>/dev/null || true)
    [ -z "$recommends" ] || echo "  $PKG deb Recommends: $recommends"
    dpkg-deb -f "$DEB" Maintainer Homepage Version > "$WORK/meta-deb-$PKG.txt"

    dpkg-deb -c "$DEB" | awk '{print $6}' | sed 's|^\./|/|' | grep -v '/$' | sort > "$WORK/deb-files.txt"
    # Regular files in the deb that are not in the expected list (e.g. copyright, changelog) are reported.
    comm -13 "$EXPECTED" "$WORK/deb-files.txt" | while read -r extra; do
        case "$extra" in
            /usr/share/doc/$PKG/copyright|/usr/share/doc/$PKG/changelog.Debian.gz) ;;
            *) echo "test-client-packages: unexpected extra file in deb: $extra" >&2; touch "$WORK/extra-failed" ;;
        esac
    done
    [ ! -e "$WORK/extra-failed" ] || fail "unexpected files in the $PKG deb (see above)"
    comm -23 "$EXPECTED" "$WORK/deb-files.txt" > "$WORK/missing.txt"
    [ ! -s "$WORK/missing.txt" ] || fail "files missing from the $PKG deb: $(tr '\n' ' ' < "$WORK/missing.txt")"
    if grep -q '^/etc/' "$WORK/deb-files.txt"; then
        fail "the $PKG deb ships files below /etc: $(grep '^/etc/' "$WORK/deb-files.txt" | tr '\n' ' ')"
    fi
    pass "$PKG deb file list: $(wc -l < "$EXPECTED") expected files present, nothing below /etc"

    # --- .rpm: metadata, contents and requires -------------------------------------------------
    rpm_name=$(rpm -qp --queryformat '%{NAME}' "$RPM")
    [ "$rpm_name" = "$PKG" ] || fail "rpm Name is '$rpm_name', expected $PKG"
    rpm_arch=$(rpm -qp --queryformat '%{ARCH}' "$RPM")
    [ "$rpm_arch" = "$ARCH" ] || fail "rpm Architecture is '$rpm_arch', expected $ARCH"
    rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' "$RPM" | sed 's/^/  rpm: /'
    rpm -qpR "$RPM" | grep -i 'systemd\|nftables' | sed "s/^/  $PKG rpm requires\/recommends: /" || true
    case "$PKG" in
        swarmblock-client)
            rpm -qpR "$RPM" | grep -q '^systemd' || fail "the rpm does not require systemd"
            ;;
        swarmblockctl)
            # Only rpmlib() capabilities are allowed: the binary is static and needs nothing else.
            other=$(rpm -qpR "$RPM" | grep -v '^rpmlib(' || true)
            [ -z "$other" ] || fail "the swarmblockctl rpm has requires: $(echo "$other" | tr '\n' ' ')"
            ;;
    esac
    # The package must install without Docker: no hard requirement on the group docker in either format.
    if rpm -qpR "$RPM" | grep -q '^group(docker)'; then
        fail "the rpm requires group(docker); the package must install without Docker"
    fi
    # A static binary has no shared library requirements; an rpm that lists one means a dynamic build.
    if rpm -qpR "$RPM" | grep -q 'libc\.so\|ld-linux'; then
        fail "the rpm requires a shared C library: $(rpm -qpR "$RPM" | grep 'libc\.so\|ld-linux' | tr '\n' ' ')"
    fi
    rpm -qpl "$RPM" | grep '^/etc/' > "$WORK/rpm-etc.txt" || true
    [ ! -s "$WORK/rpm-etc.txt" ] || fail "the $PKG rpm ships files below /etc: $(tr '\n' ' ' < "$WORK/rpm-etc.txt")"
    rpm -qpl "$RPM" | sort > "$WORK/rpm-files.txt"
    while read -r path; do
        grep -qx "$path" "$WORK/rpm-files.txt" || fail "file missing from the $PKG rpm: $path"
    done < "$EXPECTED"
    pass "$PKG rpm file list: all expected files present, nothing below /etc"
    rpm -qp --queryformat 'Packager: %{PACKAGER}\nURL: %{URL}\nLicense: %{LICENSE}\nVersion: %{VERSION}\n' \
        "$RPM" > "$WORK/meta-rpm-$PKG.txt"

    # --- binary: static, ELF machine type, identity between formats ----------------------------
    dpkg-deb -x "$DEB" "$WORK/deb-root-$PKG"
    BIN="$WORK/deb-root-$PKG/usr/bin/$PKG"
    [ -x "$BIN" ] || fail "binary not executable in the $PKG deb"
    machine=$(readelf -h "$BIN" | sed -n 's/.*Machine: *//p')
    case "$machine" in
        *"$MACHINE"*) pass "$PKG ELF machine: $machine" ;;
        *) fail "$PKG ELF machine is '$machine', expected $MACHINE" ;;
    esac
    if readelf -l "$BIN" | grep -q 'INTERP'; then
        fail "the $PKG binary has a program interpreter (not static)"
    fi
    if readelf -d "$BIN" 2>/dev/null | grep -q '(NEEDED)'; then
        fail "the $PKG binary needs shared libraries (not static): $(readelf -d "$BIN" | grep '(NEEDED)' | tr '\n' ' ')"
    fi
    pass "$PKG binary is static (no interpreter, no NEEDED libraries)"

    deb_md5=$(md5sum "$BIN" | cut -d' ' -f1)
    mkdir -p "$WORK/rpm-root-$PKG"
    (cd "$WORK/rpm-root-$PKG" && rpm2cpio "$RPM" | cpio -idm --quiet) || fail "could not unpack the $PKG rpm payload"
    rpm_bin="$WORK/rpm-root-$PKG/usr/bin/$PKG"
    [ -f "$rpm_bin" ] || fail "$PKG binary not found in the rpm payload"
    rpm_md5=$(md5sum "$rpm_bin" | cut -d' ' -f1)
    [ "$deb_md5" = "$rpm_md5" ] || fail "$PKG binary differs between deb ($deb_md5) and rpm ($rpm_md5)"
    pass "$PKG binary identical in deb and rpm (md5 $deb_md5)"

    # Runs only when the architecture matches the host.
    if [ "$(uname -m)" = "$ARCH" ] || { [ "$ARCH" = aarch64 ] && [ "$(uname -m)" = arm64 ]; }; then
        case "$PKG" in
            swarmblock-client)
                # Without arguments: usage on stderr and exit status 2.
                "$BIN" >/dev/null 2>&1 && rc=0 || rc=$?
                [ "$rc" -eq 2 ] || fail "$PKG binary without arguments exits with $rc, expected 2 (usage)"
                pass "$PKG without arguments prints usage and exits 2"
                ;;
            swarmblockctl)
                "$BIN" --help 2>/dev/null | head -n 1 | grep -q '^usage: swarmblockctl' \
                    || fail "swarmblockctl --help does not print the usage line"
                "$BIN" --help >/dev/null 2>&1 && rc=0 || rc=$?
                [ "$rc" -eq 0 ] || fail "swarmblockctl --help exits with $rc, expected 0"
                pass "swarmblockctl --help prints usage and exits 0"
                ;;
        esac
    else
        echo "  note: $PKG binary is for $MACHINE, not run on this host"
    fi
}

# Expected contents of each package (no etc files, no live configuration).
cat > "$WORK/expected-swarmblock-client.txt" <<'LIST'
/usr/bin/swarmblock-client
/usr/lib/systemd/system/swarmblock-client.service
/usr/lib/systemd/system/swarmblock-docker-reader.service
/usr/lib/systemd/system/swarmblock-enforcer.service
/usr/lib/sysusers.d/swarmblock.conf
/usr/lib/tmpfiles.d/swarmblock.conf
/usr/share/doc/swarmblock-client/LICENSE-APACHE
/usr/share/doc/swarmblock-client/LICENSE-MIT
/usr/share/doc/swarmblock-client/examples/client.toml
/usr/share/doc/swarmblock-client/examples/enforcer.toml
LIST
cat > "$WORK/expected-swarmblockctl.txt" <<'LIST'
/usr/bin/swarmblockctl
/usr/share/doc/swarmblockctl/LICENSE-APACHE
/usr/share/doc/swarmblockctl/LICENSE-MIT
LIST

check_package swarmblock-client
# The client package creates only the client users and directories (no master or bouncer entries).
for f in usr/lib/sysusers.d/swarmblock.conf usr/lib/tmpfiles.d/swarmblock.conf; do
    if grep -Eq 'swarmblock-(master|bouncer)' "$WORK/deb-root-swarmblock-client/$f"; then
        fail "$f contains master or bouncer entries"
    fi
done
pass "sysusers and tmpfiles contain no master or bouncer entries"

check_package swarmblockctl

# Same maintainer, homepage, version and license in both packages.
for fmt in deb rpm; do
    client_meta=$WORK/meta-$fmt-swarmblock-client.txt
    ctl_meta=$WORK/meta-$fmt-swarmblockctl.txt
    cmp -s "$client_meta" "$ctl_meta" || fail "$fmt metadata differs between swarmblock-client and swarmblockctl"
done
pass "metadata (maintainer, homepage, version, license) identical in both packages"

echo "test-client-packages: static checks passed for $ARCH (container install tests: see test-install.sh)"
