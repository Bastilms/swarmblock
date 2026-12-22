#!/bin/sh
# Checks inside one systemd guest of repo-test.sh (this folder is mounted read-only at /tests).
# Runs as root, with the test CA trusted and git.ar21.de mapped to the test TLS front.
#
# Usage: guest.sh <deb|rpm> <phase> [version]
#   tamper          changed index or package is refused (uses a copy of the registry in /tmp/tamper)
#   check-install   state after the first install of <version> (no service enabled or running)
#   configure       example configuration, one service started, snapshot for the upgrade check
#   upgrade         checks after the upgrade to <version> (run with the guide's commands); against the snapshot
#   remove          checks after the removal (guide's commands); config, state and users are kept
#   ctl-install     installs swarmblockctl <version> from the registry and runs its help
#   ctl-upgrade     upgrades swarmblockctl to <version>
#   ctl-remove      swarmblockctl <version> outlived the removal of the client; removes it
#   purge           checks after the purge (deb only, guide's commands); config, state and users are still kept
#
# Each check prints "guest: ok: ..."; the first failure prints "guest: FAIL: ..." and exits 1.
set -eu

FAMILY=$1
PHASE=$2
VERSION=${3:-}
REGISTRY=https://git.ar21.de/api/packages/sebleh
SNAP=/tmp/swb-snapshot
TAMPER=/tmp/tamper
UNITS="swarmblock-client.service swarmblock-enforcer.service swarmblock-docker-reader.service"
CONFIGS="/etc/swarmblock/client.toml /etc/swarmblock/enforcer.toml"

ok() {
    echo "guest: ok: $*"
}

fail() {
    echo "guest: FAIL: $*" >&2
    exit 1
}

check() {
    # check DESCRIPTION COMMAND...
    desc=$1
    shift
    if "$@" >/dev/null 2>&1; then
        ok "$desc"
    else
        fail "$desc"
    fi
}

# installed_version [PACKAGE]: version of the installed package, empty if it is not installed.
installed_version() {
    pkg=${1:-swarmblock-client}
    if [ "$FAMILY" = deb ]; then
        dpkg-query -W -f='${Status} ${Version}\n' "$pkg" 2>/dev/null \
            | sed -n 's/^install ok installed //p'
    else
        # rpm -q prints "not installed" on stdout when the package is absent: print the version only if present.
        if rpm -q "$pkg" >/dev/null 2>&1; then
            rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$pkg"
        fi
    fi
}

package_installed() {
    [ -n "$(installed_version)" ]
}

# expect_version [PACKAGE]
expect_version() {
    got=$(installed_version "$@")
    [ "$got" = "$VERSION-1" ] || fail "installed version of ${1:-swarmblock-client} is '$got', expected $VERSION-1"
    ok "installed version of ${1:-swarmblock-client}: $got"
}

# ctl_pkg COMMAND: installs, upgrades or removes swarmblockctl with the package manager of the guest.
ctl_pkg() {
    if [ "$FAMILY" = deb ]; then tool=apt-get; else tool=dnf; fi
    DEBIAN_FRONTEND=noninteractive $tool -y "$1" swarmblockctl >/tmp/ctl.log 2>&1 \
        || { cat /tmp/ctl.log >&2; fail "$tool $1 swarmblockctl"; }
}

stat_line() {
    stat -c '%U:%G %a' "$1" 2>/dev/null || echo missing
}

expect_stat() {
    # expect_stat PATH OWNER:GROUP MODE
    got=$(stat_line "$1")
    [ "$got" = "$2 $3" ] || fail "$1 is '$got', expected '$2 $3'"
    ok "$1 is $2 $3"
}

unit_state() {
    # unit_state UNIT: active state, enablement and InvocationID in one line
    echo "$(systemctl is-active "$1" 2>/dev/null || true) $(systemctl is-enabled "$1" 2>/dev/null || true) $(systemctl show -p InvocationID --value "$1")"
}

snapshot() {
    : > "$SNAP"
    for u in $UNITS; do
        echo "unit $u $(unit_state "$u")" >> "$SNAP"
    done
    for c in $CONFIGS /var/lib/swarmblock/state.db; do
        echo "file $c $(md5sum "$c" 2>/dev/null | cut -d' ' -f1)" >> "$SNAP"
    done
}

snapshot_value() {
    # snapshot_value KIND NAME FIELD
    awk -v k="$1" -v n="$2" -v f="$3" '$1 == k && $2 == n { print $f; exit }' "$SNAP"
}

check_units_kept() {
    # Units that were active before the upgrade are restarted (new InvocationID, still active); units that
    # were not active are not started; nothing gets enabled.
    for u in $UNITS; do
        before_active=$(snapshot_value unit "$u" 3)
        before_enabled=$(snapshot_value unit "$u" 4)
        before_id=$(snapshot_value unit "$u" 5)
        now=$(unit_state "$u")
        now_active=$(echo "$now" | cut -d' ' -f1)
        now_enabled=$(echo "$now" | cut -d' ' -f2)
        now_id=$(echo "$now" | cut -d' ' -f3)
        [ "$now_enabled" = "$before_enabled" ] || fail "$u enablement changed from $before_enabled to $now_enabled"
        if [ "$before_active" = active ]; then
            [ "$now_active" = active ] || fail "$u was active before the upgrade and is $now_active now"
            [ "$now_id" != "$before_id" ] || fail "$u was active but was not restarted by the upgrade"
            ok "$u restarted by the upgrade (was active, still active)"
        else
            [ "$now_active" = "$before_active" ] || fail "$u was $before_active and is $now_active after the upgrade"
            [ "$now_id" = "$before_id" ] || fail "$u was not active but was started by the upgrade"
            ok "$u untouched by the upgrade (was $before_active, not started)"
        fi
    done
}

check_files_kept() {
    for c in $CONFIGS /var/lib/swarmblock/state.db; do
        before=$(snapshot_value file "$c" 3)
        now=$(md5sum "$c" 2>/dev/null | cut -d' ' -f1)
        [ -n "$before" ] && [ "$now" = "$before" ] || fail "$c changed or is missing (md5 $now, before $before)"
        ok "$c kept unchanged"
    done
}

check_binary_and_units_installed() {
    check "binary is executable" test -x /usr/bin/swarmblock-client
    # The client has no -version flag: usage on stderr and exit status 2.
    check "binary prints usage and exits 2" sh -c '/usr/bin/swarmblock-client >/dev/null 2>&1; test $? -eq 2'
    for f in $UNITS; do
        check "unit $f installed" test -f "/usr/lib/systemd/system/$f"
    done
    check "sysusers.d file installed" test -f /usr/lib/sysusers.d/swarmblock.conf
    check "tmpfiles.d file installed" test -f /usr/lib/tmpfiles.d/swarmblock.conf
    check "example client.toml installed" test -f /usr/share/doc/swarmblock-client/examples/client.toml
    check "example enforcer.toml installed" test -f /usr/share/doc/swarmblock-client/examples/enforcer.toml
    check "docker reader unit grants group docker at runtime" grep -qx 'SupplementaryGroups=docker' /usr/lib/systemd/system/swarmblock-docker-reader.service
}

check_users() {
    check "user swarmblock exists" getent passwd swarmblock
    check "user swarmblock-enforcer exists" getent passwd swarmblock-enforcer
    check "user swarmblock-docker exists" getent passwd swarmblock-docker
    check "group swarmblock-enforcer exists" getent group swarmblock-enforcer
    check "swarmblock-docker group exists" getent group swarmblock-docker
    check "swarmblock is in group swarmblock-docker" sh -c 'id -nG swarmblock | tr " " "\n" | grep -qx swarmblock-docker'
    check "swarmblock-docker is not a member of group docker" sh -c '! id -nG swarmblock-docker | tr " " "\n" | grep -qx docker'
    check "no master user from the client package" sh -c '! getent passwd swarmblock-master'
    check "no bouncer user from the client package" sh -c '! getent passwd swarmblock-bouncer'
}

check_dirs() {
    expect_stat /etc/swarmblock root:root 755
    expect_stat /var/lib/swarmblock swarmblock:swarmblock 700
    expect_stat /var/lib/swarmblock/keys swarmblock:swarmblock 700
    expect_stat /var/lib/swarmblock-enforcer swarmblock-enforcer:swarmblock-enforcer 700
    check "no bouncer state directory" test ! -e /var/lib/swarmblock-bouncer
}

check_not_running() {
    for u in $UNITS; do
        state=$(unit_state "$u")
        active=$(echo "$state" | cut -d' ' -f1)
        enabled=$(echo "$state" | cut -d' ' -f2)
        [ "$active" = inactive ] || fail "$u is $active after install; no service may start by itself"
        case "$enabled" in
            disabled|static) ;;
            *) fail "$u is $enabled after install; no service may be enabled" ;;
        esac
    done
    ok "no service is active or enabled after install"
    check "no live client.toml or enforcer.toml shipped" sh -c 'test ! -e /etc/swarmblock/client.toml && test ! -e /etc/swarmblock/enforcer.toml'
}

# apt_refused DESCRIPTION: apt-get update must fail or report a bad signature or hash. apt-get update can exit 0
# with warnings when it keeps the old lists, so the output is checked too.
apt_refused() {
    rc=0
    $apt update >"$TAMPER/update.log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ] && ! grep -Eq 'BADSIG|not signed|Hash Sum mismatch|signatures were invalid' "$TAMPER/update.log"; then
        cat "$TAMPER/update.log" >&2
        fail "$1"
    fi
    ok "apt refuses the change (exit $rc): $(grep -Eo 'BADSIG|not signed|Hash Sum mismatch|signatures were invalid' "$TAMPER/update.log" | head -1 || true)"
}

tamper_deb() {
    # Index and package of the registry are copied and changed; apt must refuse each change.
    arch=$(dpkg --print-architecture)
    rm -rf "$TAMPER"
    T=$TAMPER/deb
    mkdir -p "$T/dists/stable/main/binary-amd64" "$T/dists/stable/main/binary-arm64" "$T/pool/stable/main" \
        "$T/lists/partial" "$T/cache/archives/partial"
    curl -fsS -o "$T/repository.key" "$REGISTRY/debian/repository.key"
    for f in dists/stable/InRelease dists/stable/Release dists/stable/Release.gpg \
        dists/stable/main/binary-amd64/Packages dists/stable/main/binary-amd64/Packages.gz \
        dists/stable/main/binary-amd64/Packages.xz dists/stable/main/binary-arm64/Packages \
        dists/stable/main/binary-arm64/Packages.gz dists/stable/main/binary-arm64/Packages.xz; do
        curl -fsS -o "$T/$f" "$REGISTRY/debian/$f"
    done
    for a in amd64 arm64; do
        curl -fsS -o "$T/pool/stable/main/swarmblock-client_${VERSION}-1_$a.deb" \
            "$REGISTRY/debian/pool/stable/main/swarmblock-client_${VERSION}-1_$a.deb"
    done
    printf 'deb [signed-by=%s] file:%s stable main\n' "$T/repository.key" "$T" > "$TAMPER/deb.list"
    apt="apt-get -y -o Dir::Etc::sourcelist=$TAMPER/deb.list -o Dir::Etc::sourceparts=- -o Dir::State::Lists=$T/lists -o Dir::Cache=$T/cache"
    $apt update >/dev/null 2>&1 || fail "control: apt-get update with the copied registry failed"
    ok "control: apt accepts the copied, signed index"

    cp "$T/dists/stable/InRelease" "$T/InRelease.orig"
    sed 's/^Date: .*/Date: Sat, 01 Jan 2028 00:00:00 UTC/' "$T/InRelease.orig" > "$T/dists/stable/InRelease"
    apt_refused "apt accepted a changed InRelease (signature not checked)"
    ok "apt refuses a changed InRelease"
    cp "$T/InRelease.orig" "$T/dists/stable/InRelease"

    # apt prefers the compressed indexes: remove them, so that apt falls back to the changed plain index.
    cp -R "$T/dists/stable/main/binary-$arch" "$TAMPER/binary-$arch.orig"
    rm -f "$T/dists/stable/main/binary-$arch/Packages.gz" "$T/dists/stable/main/binary-$arch/Packages.xz"
    printf 'Origin: tampered\n' | cat - "$TAMPER/binary-$arch.orig/Packages" > "$T/dists/stable/main/binary-$arch/Packages"
    # With an unchanged InRelease apt keeps its lists and would not fetch the index again: start from empty lists.
    rm -rf "$T/lists" && mkdir -p "$T/lists/partial"
    apt_refused "apt accepted a changed Packages index"
    rm -rf "$T/dists/stable/main/binary-$arch" "$T/lists"
    cp -R "$TAMPER/binary-$arch.orig" "$T/dists/stable/main/binary-$arch"
    mkdir -p "$T/lists/partial"
    $apt update >/dev/null 2>&1 || fail "control: apt-get update after restoring the index failed"

    printf 'changed' >> "$T/pool/stable/main/swarmblock-client_${VERSION}-1_$arch.deb"
    if $apt install swarmblock-client >/dev/null 2>&1; then fail "apt installed a changed package"; fi
    if package_installed; then fail "a changed package left swarmblock-client installed"; fi
    ok "apt refuses a changed .deb (hash does not match the signed index)"
}

tamper_rpm() {
    T=$TAMPER/rpm
    mkdir -p "$T/repodata" "$T/repos" "$T/cache"
    curl -fsS -o "$T/repository.key" "$REGISTRY/rpm/repository.key"
    curl -fsS -o "$T/repodata/repomd.xml" "$REGISTRY/rpm/repodata/repomd.xml"
    curl -fsS -o "$T/repodata/repomd.xml.asc" "$REGISTRY/rpm/repodata/repomd.xml.asc"
    for href in $(grep -o 'location href="[^"]*"' "$T/repodata/repomd.xml" | sed 's/location href="//; s/"$//'); do
        mkdir -p "$T/$(dirname "$href")"
        curl -fsS -o "$T/$href" "$REGISTRY/rpm/$href"
    done
    rpm_file="$T/swarmblock-client-${VERSION}-1.$(uname -m).rpm"
    curl -fsS -o "$rpm_file" "$REGISTRY/rpm/package/swarmblock-client/${VERSION}-1/$(uname -m)"
    cat > "$T/repos/swarmblock-tamper.repo" <<EOF
[swarmblock-tamper]
name=tamper test copy
baseurl=file://$T
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=file://$T/repository.key
EOF
    dnf_t="dnf -y --setopt=reposdir=$T/repos --setopt=cachedir=$T/cache --repo=swarmblock-tamper"
    $dnf_t makecache --refresh >"$TAMPER/dnf.log" 2>&1 || { cat "$TAMPER/dnf.log" >&2; fail "control: dnf makecache with the copied registry failed"; }
    ok "control: dnf accepts the copied, signed repository metadata"

    cp "$T/repodata/repomd.xml" "$T/repomd.orig"
    echo '<!-- changed -->' >> "$T/repodata/repomd.xml"
    if $dnf_t makecache --refresh >/dev/null 2>&1; then fail "dnf accepted a changed repomd.xml"; fi
    ok "dnf refuses a changed repomd.xml (repo_gpgcheck)"
    cp "$T/repomd.orig" "$T/repodata/repomd.xml"
    $dnf_t makecache --refresh >/dev/null 2>&1 || fail "control: dnf makecache after restoring repomd.xml failed"

    printf 'changed' >> "$rpm_file"
    if $dnf_t install swarmblock-client >/dev/null 2>&1; then fail "dnf installed a changed rpm"; fi
    if package_installed; then fail "a changed rpm left swarmblock-client installed"; fi
    ok "dnf refuses a changed .rpm (checksum does not match the signed metadata)"
}

case "$PHASE" in
    tamper)
        if [ "$FAMILY" = deb ]; then tamper_deb; else tamper_rpm; fi
        ;;
    check-install)
        expect_version
        check_binary_and_units_installed
        check_users
        check_dirs
        check_not_running
        ;;
    configure)
        for c in client enforcer; do
            cp "/usr/share/doc/swarmblock-client/examples/$c.toml" "/etc/swarmblock/$c.toml"
        done
        echo marker-state > /var/lib/swarmblock/state.db
        chown swarmblock:swarmblock /var/lib/swarmblock/state.db
        # The real enforcer needs an enrolled client (client_id, master key from a master), which this test
        # does not have. Without it the unit restarts in a loop, so a drop-in replaces only its ExecStart by
        # sleep: the unit is then active and the package's try-restart can be observed. Not a test of the enforcer.
        mkdir -p /etc/systemd/system/swarmblock-enforcer.service.d
        printf '[Service]\nExecStart=\nExecStart=/bin/sleep infinity\n' > /etc/systemd/system/swarmblock-enforcer.service.d/test-stand-in.conf
        systemctl daemon-reload
        systemctl start swarmblock-enforcer.service
        sleep 2
        [ "$(systemctl is-active swarmblock-enforcer.service)" = active ] || fail "the stand-in enforcer is not active"
        snapshot
        ok "configuration written, snapshot taken"
        ;;
    upgrade)
        # The upgrade itself ran with the commands of the guide (repo-test.sh); this phase checks the result.
        expect_version
        check_binary_and_units_installed
        check_units_kept
        check_files_kept
        check_users
        ;;
    remove)
        # The removal ran with the commands of the guide; this phase checks the result.
        if package_installed; then fail "package still installed after remove"; fi
        ok "package removed"
        check "binary removed" test ! -e /usr/bin/swarmblock-client
        for f in $UNITS; do
            check "unit $f removed" test ! -e "/usr/lib/systemd/system/$f"
        done
        for u in $UNITS; do
            state=$(unit_state "$u")
            [ "$(echo "$state" | cut -d' ' -f1)" = inactive ] || fail "$u still active after remove"
            [ "$(echo "$state" | cut -d' ' -f2)" != enabled ] || fail "$u still enabled after remove"
        done
        ok "no swarmblock service active or enabled after remove"
        check_files_kept
        check_users
        ;;
    ctl-install|ctl-upgrade)
        # apt-get upgrades an installed package with install; dnf needs upgrade for that.
        if [ "$PHASE" = ctl-upgrade ] && [ "$FAMILY" = rpm ]; then ctl_pkg upgrade; else ctl_pkg install; fi
        expect_version swarmblockctl
        check "swarmblockctl prints its help" sh -c 'swarmblockctl --help | grep -q "^usage: swarmblockctl"'
        ;;
    ctl-remove)
        expect_version swarmblockctl
        ctl_pkg remove
        [ -z "$(installed_version swarmblockctl)" ] || fail "swarmblockctl still installed after remove"
        check "swarmblockctl binary removed" test ! -e /usr/bin/swarmblockctl
        ;;
    purge)
        [ "$FAMILY" = deb ] || fail "purge is a dpkg command; rpm has no purge"
        if package_installed; then fail "package still installed after purge"; fi
        ok "package purged"
        check_files_kept
        check_users
        ;;
    *)
        fail "unknown phase: $PHASE"
        ;;
esac
echo "guest: $FAMILY $PHASE passed"
