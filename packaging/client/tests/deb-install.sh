#!/bin/sh
# Install test for the swarmblock-client and swarmblockctl .deb files inside a clean container.
# Run by test-install.sh (container mounted read-only at /pkgs and this folder at /tests).
#
# Usage: deb-install.sh <client-deb> <swarmblockctl-deb> <with-docker-group|without-docker-group|ctl-only>
#   with-docker-group, without-docker-group: client and swarmblockctl are installed together
#   ctl-only:                                swarmblockctl alone (no client files, no client users)
set -eu

DEB=$1
CTL_DEB=$2
MODE=$3
LOG=/tmp/swb-install.log
export DEBIAN_FRONTEND=noninteractive

log() {
    echo "deb-install: $*"
}

fail() {
    echo "deb-install: FAIL: $*" >&2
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

apt-get update -qq >/dev/null
# debian:12-slim excludes /usr/share/doc in dpkg (path-exclude). Remove that so the documentation files are
# installed as on a normal system; otherwise the example and license checks cannot pass.
grep -l "^path-exclude" /etc/dpkg/dpkg.cfg.d/* 2>/dev/null | xargs -r sed -i "/^path-exclude/d"
if [ "$MODE" = ctl-only ]; then
    log "installing $CTL_DEB ($MODE)"
    apt-get install -y -qq "$CTL_DEB" >"$LOG" 2>&1 || fail "apt-get install of swarmblockctl failed"
    check_ctl
    check "no client binary installed" test ! -e /usr/bin/swarmblock-client
    check "no client configuration directory created" test ! -e /etc/swarmblock
    check "no swarmblock user created" sh -c '! getent passwd swarmblock'
    check "no service unit installed" test ! -e /usr/lib/systemd/system/swarmblock-client.service

    log "removing swarmblockctl"
    apt-get remove -y -qq swarmblockctl >"$LOG" 2>&1 || fail "apt-get remove of swarmblockctl failed"
    check "swarmblockctl binary removed" test ! -e /usr/bin/swarmblockctl
    # shellcheck disable=SC2016 # \${Status} must reach the inner sh unexpanded (dpkg-query format string)
    check "swarmblockctl not installed" sh -c '! dpkg-query -W -f="\${Status}" swarmblockctl 2>/dev/null | grep -q "install ok installed"'
    log "all checks passed ($MODE)"
    exit 0
fi

if [ "$MODE" = with-docker-group ]; then
    # The docker package creates this group; the user swarmblock-docker needs it (see sysusers.d).
    groupadd --system docker
fi

# The client and swarmblockctl are installed together: swarmblockctl must install next to the client.
log "installing $DEB and $CTL_DEB ($MODE)"
apt-get install -y -qq "$DEB" "$CTL_DEB" >"$LOG" 2>&1 || fail "apt-get install failed"
grep 'swarmblock-client: warning' "$LOG" | sed 's/^/deb-install: /' || true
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

stat_line() {
    stat -c '%U:%G %a' "$1"
}
expect_dir() {
    # expect_dir PATH OWNER:GROUP MODE
    got=$(stat_line "$1" 2>/dev/null || echo missing)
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
apt-get install -y -qq --reinstall "$DEB" >"$LOG" 2>&1 || fail "reinstall failed"
check "binary still works after reinstall" sh -c '/usr/bin/swarmblock-client >/dev/null 2>&1; test $? -eq 2'
check "config marker survives reinstall" test -f /etc/swarmblock/client.toml

log "removing"
apt-get remove -y -qq swarmblock-client >"$LOG" 2>&1 || fail "apt-get remove failed"
grep -q 'were KEPT' "$LOG" || fail "removal hint about kept files is missing"
check "binary removed" test ! -e /usr/bin/swarmblock-client
check "unit removed" test ! -e /usr/lib/systemd/system/swarmblock-client.service
check "config marker survives removal" test -f /etc/swarmblock/client.toml
check "state marker survives removal" test -f /var/lib/swarmblock/state.db
check "user swarmblock kept" getent passwd swarmblock
# After `remove` dpkg keeps a residual record (config-files); only "install ok installed" counts as installed.
# shellcheck disable=SC2016 # \${Status} must reach the inner sh unexpanded (dpkg-query format string)
check "package not installed" sh -c '! dpkg-query -W -f="\${Status}" swarmblock-client 2>/dev/null | grep -q "install ok installed"'
check "swarmblockctl survives the removal of the client" test -x /usr/bin/swarmblockctl

log "removing swarmblockctl"
apt-get remove -y -qq swarmblockctl >"$LOG" 2>&1 || fail "apt-get remove of swarmblockctl failed"
check "swarmblockctl binary removed" test ! -e /usr/bin/swarmblockctl
check "swarmblockctl not installed" sh -c '! dpkg-query -W -f="\${Status}" swarmblockctl 2>/dev/null | grep -q "install ok installed"'

log "all checks passed ($MODE)"
