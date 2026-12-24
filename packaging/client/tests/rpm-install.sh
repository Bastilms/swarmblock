#!/bin/sh
# Install test for the swarmblock-client and swarmblockctl .rpm files inside a clean rockylinux:9 container.
# Run by test-install.sh (container mounted read-only at /pkgs and this folder at /tests).
#
# Usage: rpm-install.sh <client-rpm> <swarmblockctl-rpm> <with-docker-group|without-docker-group|ctl-only>
#   with-docker-group, without-docker-group: client and swarmblockctl are installed together
#   ctl-only:                                swarmblockctl alone (no client files, no client users)
set -eu

RPM_FILE=$1
CTL_RPM=$2
MODE=$3
LOG=/tmp/swb-install.log

log() {
    echo "rpm-install: $*"
}

fail() {
    echo "rpm-install: FAIL: $*" >&2
    [ -f "$LOG" ] && cat "$LOG" >&2
    exit 1
}

check() {
    # check DESCRIPTION COMMAND...
    desc=$1
    shift
    if "$@" >/dev/null 2>&1; then
        log "ok: $desc"
    else
        fail "$desc"
    fi
}

# swarmblockctl is a static binary without dependencies; it checks only its own files and its help output.
check_ctl() {
    check "swarmblockctl binary is executable" test -x /usr/bin/swarmblockctl
    check "swarmblockctl --help exits 0" sh -c '/usr/bin/swarmblockctl --help >/dev/null 2>&1'
    check "swarmblockctl --help prints usage" sh -c '/usr/bin/swarmblockctl --help 2>/dev/null | head -n 1 | grep -q "^usage: swarmblockctl"'
    check "swarmblockctl license APACHE installed" test -f /usr/share/doc/swarmblockctl/LICENSE-APACHE
    check "swarmblockctl license MIT installed" test -f /usr/share/doc/swarmblockctl/LICENSE-MIT
}

# rockylinux:9 minimal images may set tsflags=nodocs; remove it so the documentation is installed.
sed -i "/^tsflags=nodocs/d" /etc/dnf/dnf.conf 2>/dev/null || true
if [ "$MODE" = ctl-only ]; then
    log "installing $CTL_RPM ($MODE)"
    dnf install -y --setopt=install_weak_deps=False "$CTL_RPM" >"$LOG" 2>&1 || fail "dnf install of swarmblockctl failed"
    check_ctl
    check "no client binary installed" test ! -e /usr/bin/swarmblock-client
    check "no client configuration directory created" test ! -e /etc/swarmblock
    check "no swarmblock user created" sh -c '! getent passwd swarmblock'
    check "no service unit installed" test ! -e /usr/lib/systemd/system/swarmblock-client.service

    log "removing swarmblockctl"
    dnf remove -y swarmblockctl >"$LOG" 2>&1 || fail "dnf remove of swarmblockctl failed"
    check "swarmblockctl binary removed" test ! -e /usr/bin/swarmblockctl
    check "swarmblockctl not installed" sh -c '! rpm -q swarmblockctl >/dev/null 2>&1'
    log "all checks passed ($MODE)"
    exit 0
fi

if [ "$MODE" = with-docker-group ]; then
    # The docker package creates this group; the user swarmblock-docker needs it (see sysusers.d).
    groupadd --system docker
fi

# The client and swarmblockctl are installed together: swarmblockctl must install next to the client.
log "installing $RPM_FILE and $CTL_RPM ($MODE)"
# Weak dependencies (nftables) are not pulled in: the package must work without them.
dnf install -y --setopt=install_weak_deps=False "$RPM_FILE" "$CTL_RPM" >"$LOG" 2>&1 || fail "dnf install failed"
grep 'swarmblock-client: warning' "$LOG" | sed 's/^/rpm-install: /' || true
# The post-install script neither warns about a missing group docker nor adds a membership, in either mode.
if grep -q 'swarmblock-client: warning' "$LOG"; then
    fail "unexpected warning from the post-install script ($MODE)"
fi
log "ok: no warning from the post-install script ($MODE)"

check_ctl
check "binary is executable" test -x /usr/bin/swarmblock-client
# No arguments: usage on stderr and exit status 2.
check "binary prints usage and exits 2" sh -c '/usr/bin/swarmblock-client >/dev/null 2>&1; test $? -eq 2'
check "swarmblock-client --version prints exactly the packaged version" sh -c '[ "$(/usr/bin/swarmblock-client --version; echo x)" = "$(printf "swarmblock-client %s\nx" "$SWB_EXPECTED_VERSION")" ]'
for f in swarmblock-client.service swarmblock-enforcer.service swarmblock-docker-reader.service; do
    check "unit $f installed" test -f "/usr/lib/systemd/system/$f"
done
check "sysusers.d file installed" test -f /usr/lib/sysusers.d/swarmblock.conf
check "tmpfiles.d file installed" test -f /usr/lib/tmpfiles.d/swarmblock.conf
check "example client.toml installed" test -f /usr/share/doc/swarmblock-client/examples/client.toml
check "example enforcer.toml installed" test -f /usr/share/doc/swarmblock-client/examples/enforcer.toml
check "no live client.toml shipped" test ! -e /etc/swarmblock/client.toml
check "no live enforcer.toml shipped" test ! -e /etc/swarmblock/enforcer.toml

check "user swarmblock exists" getent passwd swarmblock
check "user swarmblock-enforcer exists" getent passwd swarmblock-enforcer
check "user swarmblock-docker exists" getent passwd swarmblock-docker
check "group swarmblock exists" getent group swarmblock
check "group swarmblock-enforcer exists" getent group swarmblock-enforcer
check "group swarmblock-docker exists" getent group swarmblock-docker
check "swarmblock is in group swarmblock-docker" sh -c 'id -nG swarmblock | tr " " "\n" | grep -qx swarmblock-docker'
# No permanent membership in group docker, whether or not the group exists; the reader gets it from its unit.
check "swarmblock-docker is not a permanent member of group docker" sh -c '! id -nG swarmblock-docker | tr " " "\n" | grep -qx docker'
check "docker reader unit grants group docker at runtime" grep -qx 'SupplementaryGroups=docker' /usr/lib/systemd/system/swarmblock-docker-reader.service
# The client package creates only its own users and directories; master and bouncer are separate packages.
check "no master or bouncer user from the client package" sh -c '! getent passwd swarmblock-master && ! getent passwd swarmblock-bouncer'
check "no bouncer state directory from the client package" test ! -e /var/lib/swarmblock-bouncer

expect_dir() {
    # expect_dir PATH OWNER:GROUP MODE
    got=$(stat -c '%U:%G %a' "$1" 2>/dev/null || echo missing)
    if [ "$got" = "$2 $3" ]; then
        log "ok: $1 is $2 $3"
    else
        fail "$1 has '$got', expected '$2 $3'"
    fi
}
expect_dir /etc/swarmblock root:root 755
expect_dir /var/lib/swarmblock swarmblock:swarmblock 700
expect_dir /var/lib/swarmblock/keys swarmblock:swarmblock 700
expect_dir /var/lib/swarmblock-enforcer swarmblock-enforcer:swarmblock-enforcer 700

check "no service is enabled after install" sh -c '! ls /etc/systemd/system/multi-user.target.wants/swarmblock* >/dev/null 2>&1'

# Data that must survive removal.
echo "marker-config" > /etc/swarmblock/client.toml
echo "marker-state" > /var/lib/swarmblock/state.db
chown swarmblock:swarmblock /var/lib/swarmblock/state.db

log "reinstalling"
rpm -Uvh --replacepkgs "$RPM_FILE" >"$LOG" 2>&1 || fail "reinstall failed"
check "binary still works after reinstall" sh -c '/usr/bin/swarmblock-client >/dev/null 2>&1; test $? -eq 2'
check "config marker survives reinstall" test -f /etc/swarmblock/client.toml

log "removing"
dnf remove -y swarmblock-client >"$LOG" 2>&1 || fail "dnf remove failed"
grep -q 'were KEPT' "$LOG" || fail "removal hint about kept files is missing"
check "binary removed" test ! -e /usr/bin/swarmblock-client
check "unit removed" test ! -e /usr/lib/systemd/system/swarmblock-client.service
check "config marker survives removal" test -f /etc/swarmblock/client.toml
check "state marker survives removal" test -f /var/lib/swarmblock/state.db
check "user swarmblock kept" getent passwd swarmblock
check "package not installed" sh -c '! rpm -q swarmblock-client >/dev/null 2>&1'
check "swarmblockctl survives the removal of the client" test -x /usr/bin/swarmblockctl

log "removing swarmblockctl"
dnf remove -y swarmblockctl >"$LOG" 2>&1 || fail "dnf remove of swarmblockctl failed"
check "swarmblockctl binary removed" test ! -e /usr/bin/swarmblockctl
check "swarmblockctl not installed" sh -c '! rpm -q swarmblockctl >/dev/null 2>&1'

log "all checks passed ($MODE)"
