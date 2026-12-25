#!/bin/bash
# Container test of deploy/ansible: a control container (python image, ansible-core and ansible-lint installed
# with pip inside it) and systemd target containers. Run from any directory; repeatable.
#
# Creates only objects named swb-ans-*: containers, network swb-ans-net, volumes swb-ans-*, images swb-ans-t-*.
# Work files go to dist/ansible-test (git-ignored). Nothing is installed on the host.
# Cleanup runs on exit and removes exactly these objects. Images pulled for this test are not removed here.
#
# Phases: (1) fresh deployment at 0.3.0 with a second run (changed=0), backup failure, block and update to 0.4.1,
# (2) dry run off and manual block, (3) checks for secrets, (3b) admin token renewal, rejection and leftovers,
# (3c) hostile enrollment markers and host facts, expired bootstrap token,
# (4) forced enrollment failure, a client added later, forced failure after enroll, hosts entry,
# (4d) approval bound to the client's address, (4e) changed client.toml restarted after a later failure,
# (5) check mode, negative tests (missing settings, Debian 12 master), (6) Ubuntu 24.04 master that is also a client.
set -u

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
WORK="$ROOT/dist/ansible-test"
NET=swb-ans-net
SUBNET=10.98.0.0/24
CTL=swb-ans-control
PY_IMAGE=python:3.12-slim-bookworm
ANS=/w/repo/deploy/ansible
FAILS=0
SET=(-e swarmblock_master_host=master.example.org -e '{"swarmblock_allowlist": ["10.97.0.0/24"]}')

say() { printf '\n== %s\n' "$*"; }
chk() { # chk <label> <command...>
    local label=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAILS=$((FAILS + 1)); fi
}
ctl() { docker exec -i "$CTL" "$@"; }
ap() { docker exec -e ANSIBLE_REMOTE_USER=ansible -w "$ANS" "$CTL" ansible-playbook "$@"; }
names() { docker ps -a --format '{{.Names}}' | grep '^swb-ans-' || true; }
cleanup() {
    say "cleanup"
    local c
    for c in $(names); do docker rm -f "$c" >/dev/null 2>&1; done
    docker volume ls --format '{{.Name}}' | grep '^swb-ans-' | xargs -r docker volume rm >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    docker image ls --format '{{.Repository}}' | grep '^swb-ans-t-' | sort -u | xargs -r docker image rm >/dev/null 2>&1
    echo "removed: swb-ans-* containers, volumes, network $NET, images swb-ans-t-*"
}
cleanup
trap cleanup EXIT

start_target() { # <name> <image> <ip> [extra docker run args...]
    local name=$1 image=$2 ip=$3; shift 3
    docker run -d --privileged --cgroupns=host --name "$name" --hostname "$name" --network "$NET" --ip "$ip" \
        --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw "$@" "$image" >/dev/null
}
wait_systemd() { # <name>: until systemd is up, then sshd, then the host key is known to the control container
    local name=$1 i s
    for i in $(seq 1 60); do
        s=$(docker exec "$name" systemctl is-system-running 2>/dev/null)
        case "$s" in running|degraded) break;; esac
        sleep 2
    done
    docker exec "$name" sh -c 'systemctl enable --now ssh >/dev/null 2>&1 || systemctl enable --now sshd >/dev/null 2>&1'
    docker exec "$name" sh -c 'install -d -m 0700 -o ansible -g ansible /home/ansible/.ssh'
    docker exec -i "$name" sh -c 'cat > /home/ansible/.ssh/authorized_keys && chown ansible:ansible /home/ansible/.ssh/authorized_keys && chmod 0600 /home/ansible/.ssh/authorized_keys' < "$WORK/id.pub"
    ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "$name")
    for i in $(seq 1 30); do ctl sh -c "ssh-keyscan -T 5 $ip >> /root/.ssh/known_hosts 2>/dev/null"; ctl sh -c "grep -q $ip /root/.ssh/known_hosts" && return 0; sleep 2; done
    return 1
}
inventory() { # <file> <master ip> [client ips...]: writes the test inventory and copies it into the control container
    local f=$1 m=$2; shift 2
    { echo "[master]"; echo "$m"; echo; echo "[clients]"; for c in "$@"; do echo "$c"; done; } > "$f"
}
push_inventory() { # <file>: the playbook reads inventory/hosts.ini
    docker exec -i "$CTL" sh -c "cat > $ANS/inventory/hosts.ini" < "$1"
}
recap_clean() { ! grep -Eq 'failed=[1-9]|unreachable=[1-9]' "$1"; }
recap_unchanged() { ! grep -Eq 'changed=[1-9]' "$1" && grep -q 'PLAY RECAP' "$1"; }
# Recap lines of the given hosts only: exactly <count> lines, and none with changed=N (N > 0) / failed / unreachable.
recap_unchanged_for() { # <log> <host regex> <count>
    local lines; lines=$(grep -E "^$2 +:" "$1")
    [ "$(printf '%s\n' "$lines" | grep -c .)" -eq "$3" ] && ! printf '%s\n' "$lines" | grep -q 'changed=[1-9]'
}
recap_ok_for() { # <log> <host regex> <count>
    local lines; lines=$(grep -E "^$2 +:" "$1")
    [ "$(printf '%s\n' "$lines" | grep -c .)" -eq "$3" ] && ! printf '%s\n' "$lines" | grep -Eq 'failed=[1-9]|unreachable=[1-9]'
}

# Admin token helpers (run on the master host, as root). No token is printed.
admin_id() { docker exec "$MASTER" sh -c 'cut -d. -f2 /root/.config/swarmblock/admin.token'; }
mjson() { docker exec "$MASTER" swarmblockctl --json api-token list | tr -d ' \n' | sed 's/},{/}\n{/g'; }
token_revoked() { mjson | grep "\"token_id\":\"$1\"" | grep -q '"revoked_at_ms":[0-9]'; }
bootstrap_active() { mjson | grep '"name":"bootstrap' | grep -q '"revoked_at_ms":null'; }
no_bootstrap_active() { ! bootstrap_active; }
mimage() { docker exec "$MASTER" sh -c "cd /opt/swarmblock-master && docker compose ps -q master | xargs docker inspect -f '{{.Config.Image}}'"; }
old_image_running() { mimage | grep -q 0.3.0; }

mkdir -p "$WORK"
VERSION=$(tr -d ' \n' < "$ROOT/packaging/VERSION")
say "images and containers (version $VERSION)"
docker build -q -t swb-ans-t-d12 --build-arg BASE=debian:12 -f "$ROOT/deploy/ansible/tests/target.apt.Dockerfile" "$ROOT/deploy/ansible/tests" >/dev/null || exit 1
docker build -q -t swb-ans-t-d13 --build-arg BASE=debian:13 -f "$ROOT/deploy/ansible/tests/target.apt.Dockerfile" "$ROOT/deploy/ansible/tests" >/dev/null || exit 1
docker build -q -t swb-ans-t-u24 --build-arg BASE=ubuntu:24.04 -f "$ROOT/deploy/ansible/tests/target.apt.Dockerfile" "$ROOT/deploy/ansible/tests" >/dev/null || exit 1
docker build -q -t swb-ans-t-r9 --build-arg BASE=rockylinux:9 -f "$ROOT/deploy/ansible/tests/target.dnf.Dockerfile" "$ROOT/deploy/ansible/tests" >/dev/null || exit 1
docker network create --subnet "$SUBNET" "$NET" >/dev/null || exit 1
docker run -d --name "$CTL" --network "$NET" --ip 10.98.0.2 "$PY_IMAGE" sleep infinity >/dev/null || exit 1
ctl sh -c 'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssh-client >/dev/null 2>&1 && pip install -q ansible-core ansible-lint >/dev/null 2>&1 && ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519'
docker exec "$CTL" cat /root/.ssh/id_ed25519.pub > "$WORK/id.pub"
start_target swb-ans-master swb-ans-t-d13 10.98.0.10 -v swb-ans-master-docker:/var/lib/docker
start_target swb-ans-c1 swb-ans-t-d12 10.98.0.11
start_target swb-ans-c2 swb-ans-t-u24 10.98.0.12
start_target swb-ans-c3 swb-ans-t-r9 10.98.0.13
for c in swb-ans-master swb-ans-c1 swb-ans-c2 swb-ans-c3; do wait_systemd "$c"; done
chk "targets reachable over ssh with the ansible user" ctl sh -c 'ssh -o BatchMode=yes ansible@10.98.0.10 true && ssh ansible@10.98.0.13 true'
docker exec -i "$CTL" sh -c 'rm -rf /w && mkdir -p /w/repo'
docker cp "$ROOT/deploy" "$CTL:/w/repo/" && docker cp "$ROOT/packaging" "$CTL:/w/repo/" && docker cp "$ROOT/scenarios" "$CTL:/w/repo/"
inventory "$WORK/hosts-main.ini" 10.98.0.10 10.98.0.11 10.98.0.12 10.98.0.13
push_inventory "$WORK/hosts-main.ini"

say "syntax check and lint"
chk "ansible-playbook --syntax-check" ap --syntax-check site.yml
chk "ansible-lint clean" ctl sh -c "cd $ANS && ansible-lint"

say "phase 1: fresh deployment at 0.3.0 (-vvv)"
ap site.yml -vvv -e swarmblock_version=0.3.0 "${SET[@]}" > "$WORK/run1.log" 2>&1; echo "rc=$?"
chk "run 1 green" recap_clean "$WORK/run1.log"
chk "run 1 has all four hosts in the recap" test "$(grep -c '^10\.98\.0\.1[0-3] *:' "$WORK/run1.log")" -ge 4
say "phase 1: second run must change nothing"
ap site.yml -e swarmblock_version=0.3.0 "${SET[@]}" > "$WORK/run2.log" 2>&1; echo "rc=$?"
chk "run 2 green" recap_clean "$WORK/run2.log"
chk "run 2 changed=0 on all hosts" recap_unchanged "$WORK/run2.log"
grep 'PLAY RECAP' -A6 "$WORK/run2.log" | sed 's/^/  /'

MASTER=swb-ans-master
CLIENTS="swb-ans-c1 swb-ans-c2 swb-ans-c3"
svc_stamp() { # service start times of the given containers: detects restarts
    local c
    for c in "$@"; do docker exec "$c" systemctl show -p ActiveEnterTimestampMonotonic swarmblock-enforcer.service swarmblock-client.service; done
}
active_clients() { docker exec "$MASTER" swarmblockctl client list --zone default | awk '{print $1, $2, $3, $4}'; }
nft_has() { docker exec "$1" sh -c "nft list set inet swarmblock blocklist_v4 2>/dev/null | grep -q $2"; }
# The enrollment marker of a client (root only), written with the content as data, never parsed by a shell.
set_marker() { docker exec -i "$1" sh -c 'umask 077; cat > /etc/swarmblock/.ansible-enrolled' <<<"$2"; }
# Approval status of a client ID on the master ("active", "pending", ...; empty if unknown).
status_of() { docker exec "$MASTER" swarmblockctl client list --zone default | awk -v id="$1" '$1 == id {print $3}'; }

say "phase 1: update 0.3.0 -> 0.4.1 (backup, clients kept, zone, blocks kept)"
chk "master 0.3.0 running" sh -c "docker exec $MASTER sh -c 'cd /opt/swarmblock-master && docker compose ps --status running -q master' | grep -q ."
docker exec "$MASTER" swarmblockctl decision block 203.0.114.9 --zone default --ttl 1h --reason "update test" 2>&1 | tee "$WORK/decision-before.txt"
echo "--- client list before the update:"; active_clients | tee "$WORK/clients-before.txt"
svc_stamp $CLIENTS > "$WORK/svc-before-update.txt"
# Forced backup failure: the backup directory is read-only on the master host.
docker exec "$MASTER" sh -c 'mount --bind /opt/swarmblock-master/backup /opt/swarmblock-master/backup && mount -o remount,bind,ro /opt/swarmblock-master/backup'
ap site.yml -vvv "${SET[@]}" > "$WORK/run3a.log" 2>&1; rc3a=$?; echo "rc=$rc3a"
chk "backup failure stops the run (rc != 0)" test "$rc3a" -ne 0
chk "backup failure: clear message" grep -q 'Backup of the master volume failed' "$WORK/run3a.log"
chk "backup failure: master still runs the old image (0.3.0)" old_image_running
chk "backup failure: .env still names 0.3.0" docker exec "$MASTER" grep -q 'MASTER_IMAGE=.*0\.3\.0' /opt/swarmblock-master/.env
chk "backup failure: no archive left" sh -c "! docker exec $MASTER sh -c 'ls /opt/swarmblock-master/backup/*.tar.gz* 2>/dev/null' | grep -q ."
docker exec "$MASTER" umount /opt/swarmblock-master/backup
ap site.yml -vvv "${SET[@]}" > "$WORK/run3.log" 2>&1; echo "rc=$?"
chk "update run green (backup target writable again)" recap_clean "$WORK/run3.log"
chk "backup of the 0.3.0 volume, mode 0600" sh -c "docker exec $MASTER sh -c 'ls -l /opt/swarmblock-master/backup/master-data-0.3.0-*.tar.gz' | grep -q -- '-rw-------'"
chk "no partial archive left after the update" sh -c "! docker exec $MASTER sh -c 'ls /opt/swarmblock-master/backup/*.partial 2>/dev/null' | grep -q ."
chk "zone default still there" sh -c "docker exec $MASTER swarmblockctl zone list | grep -q '^default'"
chk "block 203.0.114.9 still listed after the update" sh -c "docker exec $MASTER swarmblockctl decision list --zone default | grep -q 203.0.114.9"
echo "--- client list after the update:"; active_clients | tee "$WORK/clients-after.txt"
chk "same clients after the update (no re-enrollment)" diff -q "$WORK/clients-before.txt" "$WORK/clients-after.txt"
chk "clients run 0.4.1 packages" sh -c "docker exec swb-ans-c1 dpkg -s swarmblock-client | grep -q '^Version: 0.4.1-1' && docker exec swb-ans-c2 dpkg -s swarmblock-client | grep -q '^Version: 0.4.1-1' && docker exec swb-ans-c3 rpm -q swarmblock-client | grep -q 'swarmblock-client-0.4.1-1'"
ap site.yml "${SET[@]}" > "$WORK/run4.log" 2>&1; echo "rc=$?"
chk "run after the update: green" recap_clean "$WORK/run4.log"
chk "run after the update: changed=0" recap_unchanged "$WORK/run4.log"

say "phase 2: dry run off, manual block reaches every client"
chk "dry run on by default: status says active" sh -c "docker exec swb-ans-c1 sh -c 'runuser -u swarmblock -- swarmblock-client status -config /etc/swarmblock/client.toml' | grep -q 'dry run: active'"
chk "dry run: no rule for 203.0.114.9 on c1" sh -c "! docker exec swb-ans-c1 sh -c 'nft list set inet swarmblock blocklist_v4 2>/dev/null' | grep -q 203.0.114.9"
ap site.yml -vvv "${SET[@]}" -e swarmblock_dry_run=false > "$WORK/run5.log" 2>&1; echo "rc=$?"
chk "dry run off: green" recap_clean "$WORK/run5.log"
chk "dry run off: enforcer.toml says dry_run = false" sh -c "docker exec swb-ans-c1 grep -q '^dry_run = false' /etc/swarmblock/enforcer.toml"
chk "dry run off: handlers run before the status check" sh -c "awk '/RUNNING HANDLER/ && !h {h=NR} /TASK \\[client : Client - dry run state/ && !t {t=NR} END {exit !(h && t && h<t)}' $WORK/run5.log"
docker exec "$MASTER" swarmblockctl decision block 203.0.114.10 --zone default --ttl 1h --reason "manual test" >/dev/null 2>&1
sleep 20
for c in $CLIENTS; do chk "manual block 203.0.114.10 in nftables on $c" sh -c "docker exec $c sh -c 'nft list set inet swarmblock blocklist_v4' | grep -q 203.0.114.10"; done
chk "block from before the update is applied too (203.0.114.9 on c2)" sh -c "docker exec swb-ans-c2 sh -c 'nft list set inet swarmblock blocklist_v4' | grep -q 203.0.114.9"
chk "status says dry run inactive on c3" sh -c "docker exec swb-ans-c3 sh -c 'runuser -u swarmblock -- swarmblock-client status -config /etc/swarmblock/client.toml' | grep -q 'dry run: inactive'"

say "phase 3: secrets stay on the master host"
PASS=$(docker exec "$MASTER" cat /opt/swarmblock-master/secrets/keystore_passphrase | tr -d '\n')
ADMIN=$(docker exec "$MASTER" cat /root/.config/swarmblock/admin.token | tr -d '\n')
chk "passphrase read from the master (test-only, not printed)" test -n "$PASS"
chk "no token (swbt1./swbe1.) in any run log" sh -c "! grep -Eq 'swb(t|e)1\\.' $WORK/run*.log"
chk "no private key block in any run log" sh -c "! grep -q 'PRIVATE KEY' $WORK/run*.log"
chk "passphrase not in any run log" sh -c "! grep -qF -- '$PASS' $WORK/run*.log"
chk "admin token not in any run log" sh -c "! grep -qF -- '$ADMIN' $WORK/run*.log"
docker exec $CTL sh -c "grep -rlE 'swb(t|e)1\\.' /root/.ansible /tmp /w/repo/deploy/ansible/inventory 2>/dev/null" > "$WORK/control-token-hits.txt"; chk "no token left on the control machine" test ! -s "$WORK/control-token-hits.txt"
chk "no enroll token file left on the clients" sh -c "! docker exec swb-ans-c1 test -e /etc/swarmblock/enroll.token && ! docker exec swb-ans-c3 test -e /etc/swarmblock/enroll.token"

say "phase 3b: admin token renewal, rejection and leftovers"
# Renewal: the admin token has 3 days left (less than 7): the next run replaces it and revokes the old one.
docker exec "$MASTER" sh -c 'umask 077; swarmblockctl api-token create --name short-lived --role admin --scope master --ttl 3d > /root/.config/swarmblock/short.token && mv /root/.config/swarmblock/short.token /root/.config/swarmblock/admin.token'
SHORT=$(admin_id)
ap site.yml -vvv "${SET[@]}" > "$WORK/run3b1.log" 2>&1; echo "rc=$?"
chk "renewal: run green" recap_clean "$WORK/run3b1.log"
chk "renewal: admin token replaced (new ID)" test "$(admin_id)" != "$SHORT"
chk "renewal: the old token is revoked" token_revoked "$SHORT"
chk "renewal: zone list works with the new token" docker exec "$MASTER" swarmblockctl zone list
# Failed renewal: the token is due again, and "api-token create" fails (a wrapper in /usr/local/bin comes first in
# PATH and passes every other call to the real binary). The run must fail, admin.token must not change, no .new
# file may stay behind, and the old token must still work. Then the wrapper is removed and the renewal succeeds.
admin_hash() { docker exec "$MASTER" sha256sum /root/.config/swarmblock/admin.token | cut -d' ' -f1; }
docker exec "$MASTER" sh -c 'umask 077; swarmblockctl api-token create --name short-lived-2 --role admin --scope master --ttl 3d > /root/.config/swarmblock/short.token && mv /root/.config/swarmblock/short.token /root/.config/swarmblock/admin.token'
SHORT2=$(admin_id)
HASH_BEFORE=$(admin_hash)
docker exec -i "$MASTER" sh -c 'cat > /usr/local/bin/swarmblockctl && chmod 0755 /usr/local/bin/swarmblockctl' <<'WRAP'
#!/bin/sh
case "$*" in *"api-token create"*) touch /run/swb-ans-wrapper-hit; exit 1;; esac
exec /usr/bin/swarmblockctl "$@"
WRAP
ap site.yml -vvv "${SET[@]}" > "$WORK/run3d1.log" 2>&1; RC3D=$?; echo "rc=$RC3D"
# The log is censored (no_log), so the wrapper leaves a marker file, and the stop point is the task before "fatal:".
chk "failed create: the wrapper was used" docker exec "$MASTER" test -e /run/swb-ans-wrapper-hit
chk "failed create: the run stops at the renewal task" sh -c "awk '/^TASK \[/{t=\$0} /^fatal:/{print t; exit}' $WORK/run3d1.log | grep -q 'admin token renewed'"
chk "failed create: run fails (rc != 0)" test "$RC3D" -ne 0
chk "failed create: admin.token byte-identical" test "$(admin_hash)" = "$HASH_BEFORE"
chk "failed create: no admin.token.new left" sh -c "! docker exec $MASTER test -e /root/.config/swarmblock/admin.token.new"
chk "failed create: old token still works (zone list)" docker exec "$MASTER" swarmblockctl zone list
docker exec "$MASTER" rm -f /usr/local/bin/swarmblockctl
ap site.yml -vvv "${SET[@]}" > "$WORK/run3d2.log" 2>&1; echo "rc=$?"
chk "wrapper removed: run green" recap_clean "$WORK/run3d2.log"
chk "wrapper removed: admin token renewed (new ID)" test "$(admin_id)" != "$SHORT2"
chk "wrapper removed: the old token is revoked" token_revoked "$SHORT2"
chk "wrapper removed: no admin.token.new left" sh -c "! docker exec $MASTER test -e /root/.config/swarmblock/admin.token.new"
chk "wrapper removed: zone list works with the new token" docker exec "$MASTER" swarmblockctl zone list
# Rejection: the admin token is revoked; the bootstrap way replaces it.
OLD=$(admin_id)
docker exec "$MASTER" swarmblockctl --yes api-token revoke "$OLD" >/dev/null 2>&1
ap site.yml -vvv "${SET[@]}" > "$WORK/run3b2.log" 2>&1; echo "rc=$?"
chk "rejected admin token: run green (bootstrap way)" recap_clean "$WORK/run3b2.log"
chk "rejected admin token replaced (new ID)" test "$(admin_id)" != "$OLD"
chk "new admin token works (zone list)" docker exec "$MASTER" swarmblockctl zone list
chk "no active bootstrap token left" no_bootstrap_active
chk "no bootstrap.token file left" sh -c "! docker exec $MASTER test -e /root/.config/swarmblock/bootstrap.token"
# Leftovers of an interrupted setup: an active bootstrap token without a file, and a bootstrap.token file that is
# still active. A later run revokes both and removes the file.
docker exec "$MASTER" sh -c 'swarmblockctl api-token create --name bootstrap-leftover --role admin --scope master --ttl 1d > /dev/null'
docker exec "$MASTER" sh -c 'umask 077; cd /opt/swarmblock-master && docker compose exec -T master /usr/local/bin/swarmblock-master api-token create --config /etc/swarmblock/master.toml --name bootstrap-kept --ttl 1d > /root/.config/swarmblock/bootstrap.token'
ap site.yml -vvv "${SET[@]}" > "$WORK/run3b3.log" 2>&1; echo "rc=$?"
chk "leftovers: run green" recap_clean "$WORK/run3b3.log"
chk "leftovers: no active bootstrap token left" no_bootstrap_active
chk "leftovers: bootstrap.token removed" sh -c "! docker exec $MASTER test -e /root/.config/swarmblock/bootstrap.token"
chk "leftovers: admin token still works" docker exec "$MASTER" swarmblockctl zone list
# An empty bootstrap.token from a failed run (it used to block later runs).
docker exec "$MASTER" sh -c ': > /root/.config/swarmblock/bootstrap.token'
ap site.yml -vvv "${SET[@]}" > "$WORK/run3b4.log" 2>&1; echo "rc=$?"
chk "empty bootstrap.token: run green" recap_clean "$WORK/run3b4.log"
chk "empty bootstrap.token removed" sh -c "! docker exec $MASTER test -e /root/.config/swarmblock/bootstrap.token"
ap site.yml "${SET[@]}" > "$WORK/run3b5.log" 2>&1; echo "rc=$?"
chk "normal run after the renewals: master changed=0" recap_unchanged_for "$WORK/run3b5.log" '10\.98\.0\.10' 1

say "phase 3c: hostile enrollment markers (F1), hostile host facts (F1), expired bootstrap token (F5)"
# A marker holding a shell injection: the run fails for c1 with the message, nothing runs on the master.
set_marker swb-ans-c1 "x'; touch /root/swb-ans-pwned; '"
ap site.yml -vvv "${SET[@]}" > "$WORK/run3c1.log" 2>&1; rc=$?; echo "rc=$rc"
chk "injection marker: run fails (rc != 0)" test "$rc" -ne 0
chk "injection marker: clear message" grep -q 'does not hold a valid client ID' "$WORK/run3c1.log"
chk "injection marker: c1 failed in the recap" grep -Eq '^10\.98\.0\.11 +:.*failed=1' "$WORK/run3c1.log"
chk "injection marker: c2 and c3 not failed" recap_ok_for "$WORK/run3c1.log" '10\.98\.0\.1[23]' 2
chk "injection marker: no file created on the master" sh -c "! docker exec $MASTER test -e /root/swb-ans-pwned"
# A valid ID followed by extra arguments: refused as well, nothing is approved.
set_marker swb-ans-c1 "0123456789abcdef0123456789abcdef --trust 1"
ap site.yml -vvv "${SET[@]}" > "$WORK/run3c2.log" 2>&1; rc=$?; echo "rc=$rc"
chk "marker with extra arguments: run fails (rc != 0)" test "$rc" -ne 0
chk "marker with extra arguments: clear message" grep -q 'does not hold a valid client ID' "$WORK/run3c2.log"
chk "marker with extra arguments: c1 failed in the recap" grep -Eq '^10\.98\.0\.11 +:.*failed=1' "$WORK/run3c2.log"
chk "marker with extra arguments: still 3 active clients" sh -c "docker exec $MASTER swarmblockctl client list --zone default | grep -c active | grep -qx 3"
docker exec swb-ans-c1 rm -f /etc/swarmblock/.ansible-enrolled
ap site.yml -vvv "${SET[@]}" > "$WORK/run3c3.log" 2>&1; echo "rc=$?"
chk "marker removed: run green again" recap_clean "$WORK/run3c3.log"
# Hostile host facts: a host returns facts named like settings; the settings keep their group_vars values.
ap tests/hostile-facts.yml -l 10.98.0.12 > "$WORK/hostile-facts.log" 2>&1; rc=$?; echo "rc=$rc"
chk "hostile host facts: settings keep their group_vars values" test "$rc" -eq 0
# Expired, not revoked bootstrap token (ttl 1s): the first run revokes it, the next normal run changes nothing.
docker exec "$MASTER" swarmblockctl api-token create --name bootstrap-expired --role admin --scope master --ttl 1s >/dev/null
sleep 3
EXP=$(mjson | grep '"name":"bootstrap-expired"' | sed -n 's/.*"token_id":"\([^"]*\)".*/\1/p')
ap site.yml -vvv "${SET[@]}" > "$WORK/run3c4.log" 2>&1; echo "rc=$?"
chk "expired bootstrap token: run green" recap_clean "$WORK/run3c4.log"
chk "expired bootstrap token: revoked by the run" token_revoked "$EXP"
ap site.yml -vvv "${SET[@]}" > "$WORK/run3c5.log" 2>&1; echo "rc=$?"
chk "expired bootstrap token: next run green" recap_clean "$WORK/run3c5.log"
chk "expired bootstrap token: next run changed=0 on the master" recap_unchanged_for "$WORK/run3c5.log" '10\.98\.0\.10' 1
chk "expired bootstrap token: next run changed=0 on the clients" recap_unchanged_for "$WORK/run3c5.log" '10\.98\.0\.1[123]' 3

say "phase 4: forced enrollment failure, then a client added later"
start_target swb-ans-c5 swb-ans-t-u24 10.98.0.15
wait_systemd swb-ans-c5
inventory "$WORK/hosts-5.ini" 10.98.0.10 10.98.0.11 10.98.0.12 10.98.0.13 10.98.0.15
push_inventory "$WORK/hosts-5.ini"
# Forced failure: c5 cannot reach the enrollment port 7444 of the master.
docker exec swb-ans-c5 sh -c 'nft add table inet swbtest && nft "add chain inet swbtest out { type filter hook output priority 0; }" && nft add rule inet swbtest out ip daddr 10.98.0.10 tcp dport 7444 drop'
ap site.yml -vvv "${SET[@]}" > "$WORK/run6.log" 2>&1; rc6=$?; echo "rc=$rc6"
chk "forced enroll failure stops the run (rc != 0)" test "$rc6" -ne 0
chk "forced failure: the enroll step itself failed" grep -q 'Client - enroll' "$WORK/run6.log"
chk "forced failure: no enroll token file left on c5" sh -c "! docker exec swb-ans-c5 test -e /etc/swarmblock/enroll.token"
chk "forced failure: no enrollment marker (nothing enrolled)" sh -c "! docker exec swb-ans-c5 test -e /etc/swarmblock/.ansible-enrolled"
chk "forced failure: no token in the output" sh -c "! grep -Eq 'swb(t|e)1\\.' $WORK/run6.log"
chk "forced failure: no token in /etc/swarmblock or state on c5" sh -c "! docker exec swb-ans-c5 grep -rqE 'swb(t|e)1\\.' /etc/swarmblock /var/lib/swarmblock 2>/dev/null"
chk "forced failure: c1-c3 not failed" recap_ok_for "$WORK/run6.log" '10\.98\.0\.1[123]' 3
chk "forced failure (F7): no failing handler on c5 (not enrolled, no restart)" awk '/RUNNING HANDLER/ {h=1} h && /fatal:/ {bad=1} END {exit bad}' "$WORK/run6.log"
chk "forced failure (F7): no enforcer or client service started on c5" sh -c "! docker exec swb-ans-c5 systemctl is-active -q swarmblock-enforcer.service swarmblock-client.service"
docker exec swb-ans-c5 nft delete table inet swbtest
svc_stamp $CLIENTS > "$WORK/svc-before-c5.txt"
ap site.yml -vvv "${SET[@]}" > "$WORK/run7.log" 2>&1; echo "rc=$?"
chk "client c5 added after the failure: green" recap_clean "$WORK/run7.log"
chk "c5 approved and in the client list" sh -c "docker exec $MASTER swarmblockctl client list --zone default | grep -c active | grep -qx 4"
chk "c1-c3 changed=0 in run 7" recap_unchanged_for "$WORK/run7.log" '10\.98\.0\.1[123]' 3
svc_stamp $CLIENTS > "$WORK/svc-after-c5.txt"
chk "c1-c3 services not restarted by adding c5" diff -q "$WORK/svc-before-c5.txt" "$WORK/svc-after-c5.txt"

say "phase 4b: a Debian 13 client; forced failure after enroll, then a resumed run"
start_target swb-ans-c4 swb-ans-t-d13 10.98.0.14
wait_systemd swb-ans-c4
inventory "$WORK/hosts-6.ini" 10.98.0.10 10.98.0.11 10.98.0.12 10.98.0.13 10.98.0.14 10.98.0.15
push_inventory "$WORK/hosts-6.ini"
svc_stamp $CLIENTS swb-ans-c5 > "$WORK/svc-before-c4.txt"
# Forced failure after enroll: enforcer.toml is a read-only bind mount, so the template cannot replace it (rename and
# write fail), and the enforcer.toml step fails after the enroll step has succeeded.
docker exec swb-ans-c4 sh -c 'mkdir -p /etc/swarmblock && echo old > /root/enforcer.ro && touch /etc/swarmblock/enforcer.toml && mount --bind /root/enforcer.ro /etc/swarmblock/enforcer.toml && mount -o remount,bind,ro /etc/swarmblock/enforcer.toml'
ap site.yml -vvv "${SET[@]}" > "$WORK/run8a.log" 2>&1; rc8a=$?; echo "rc=$rc8a"
chk "forced failure after enroll: run fails (rc != 0)" test "$rc8a" -ne 0
chk "forced failure after enroll: the enforcer.toml step failed on c4" sh -c "grep -q 'fatal: \\[10\\.98\\.0\\.14\\]' $WORK/run8a.log"
chk "forced failure after enroll: master key installed on c4 (enroll succeeded)" docker exec swb-ans-c4 test -e /etc/swarmblock/master.pub
chk "forced failure after enroll: marker with the client ID on c4" docker exec swb-ans-c4 test -s /etc/swarmblock/.ansible-enrolled
chk "forced failure after enroll: no token in the output" sh -c "! grep -Eq 'swb(t|e)1\\.' $WORK/run8a.log"
docker exec swb-ans-c4 sh -c 'umount /etc/swarmblock/enforcer.toml && rm -f /etc/swarmblock/enforcer.toml /root/enforcer.ro'
ap site.yml -vvv "${SET[@]}" > "$WORK/run8.log" 2>&1; echo "rc=$?"
chk "resumed run: green" recap_clean "$WORK/run8.log"
chk "resumed run: c4 is active" sh -c "docker exec $MASTER swarmblockctl client list --zone default | grep -c active | grep -qx 5"
chk "resumed run: marker removed after the approval" sh -c "! docker exec swb-ans-c4 test -e /etc/swarmblock/.ansible-enrolled"
chk "resumed run: c1-c3 changed=0" recap_unchanged_for "$WORK/run8.log" '10\.98\.0\.1[123]' 3
svc_stamp $CLIENTS swb-ans-c5 > "$WORK/svc-after-c4.txt"
chk "no service restarted by adding c4" diff -q "$WORK/svc-before-c4.txt" "$WORK/svc-after-c4.txt"

say "phase 4c: a wrong line marked '# swarmblock ansible' is corrected, the administrator's line stays"
docker exec -i swb-ans-c1 sh -s <<'EOS'
grep -v '# swarmblock ansible' /etc/hosts > /tmp/hosts.test
printf '%s\n' '10.98.0.99 master.example.org # swarmblock ansible' '10.0.0.1 admin.example.org' >> /tmp/hosts.test
cat /tmp/hosts.test > /etc/hosts
rm -f /tmp/hosts.test
EOS
ap site.yml -vvv "${SET[@]}" > "$WORK/run9.log" 2>&1; echo "rc=$?"
chk "hosts entry: run green" recap_clean "$WORK/run9.log"
chk "hosts entry: marked line corrected" docker exec swb-ans-c1 grep -qxF '10.98.0.10 master.example.org # swarmblock ansible' /etc/hosts
chk "hosts entry: wrong marked line gone" sh -c "! docker exec swb-ans-c1 grep -q 10.98.0.99 /etc/hosts"
chk "hosts entry: administrator's line untouched" docker exec swb-ans-c1 grep -qxF '10.0.0.1 admin.example.org' /etc/hosts
chk "hosts entry: master name resolves to the master" sh -c "docker exec swb-ans-c1 getent hosts master.example.org | grep -q 10.98.0.10"

say "phase 4d: approval bound to the client's address (F2)"
# c6 and c7 enroll (pending on the master), then fail at enforcer.toml, as c4 did in phase 4b.
start_target swb-ans-c6 swb-ans-t-d13 10.98.0.18
start_target swb-ans-c7 swb-ans-t-d12 10.98.0.19
wait_systemd swb-ans-c6
wait_systemd swb-ans-c7
inventory "$WORK/hosts-7.ini" 10.98.0.10 10.98.0.11 10.98.0.12 10.98.0.13 10.98.0.14 10.98.0.15 10.98.0.18 10.98.0.19
push_inventory "$WORK/hosts-7.ini"
for c in swb-ans-c6 swb-ans-c7; do
    docker exec "$c" sh -c 'mkdir -p /etc/swarmblock && echo old > /root/enforcer.ro && touch /etc/swarmblock/enforcer.toml && mount --bind /root/enforcer.ro /etc/swarmblock/enforcer.toml && mount -o remount,bind,ro /etc/swarmblock/enforcer.toml'
done
ap site.yml -vvv "${SET[@]}" -l 10.98.0.18,10.98.0.19 > "$WORK/run14a.log" 2>&1; rc=$?; echo "rc=$rc"
chk "forced failure after enroll on c6 and c7: run fails" test "$rc" -ne 0
chk "c6 and c7 enrolled (marker with an ID)" sh -c "docker exec swb-ans-c6 test -s /etc/swarmblock/.ansible-enrolled && docker exec swb-ans-c7 test -s /etc/swarmblock/.ansible-enrolled"
for c in swb-ans-c6 swb-ans-c7; do
    docker exec "$c" sh -c 'umount /etc/swarmblock/enforcer.toml && rm -f /etc/swarmblock/enforcer.toml /root/enforcer.ro'
done
P=$(docker exec swb-ans-c6 cat /etc/swarmblock/.ansible-enrolled | tr -d '\n')   # pending ID of c6 (test only, not printed)
Q=$(docker exec swb-ans-c7 cat /etc/swarmblock/.ansible-enrolled | tr -d '\n')   # pending ID of c7
chk "c6 and c7 have different pending IDs" test "$P" != "$Q"
# c7's marker names the pending client of c6: the approval is refused for c7's address, c6 stays pending.
set_marker swb-ans-c7 "$P"
ap site.yml -vvv "${SET[@]}" -l 10.98.0.19 > "$WORK/run14b.log" 2>&1; rc=$?; echo "rc=$rc"
chk "marker names another pending client: run fails (rc != 0)" test "$rc" -ne 0
chk "marker names another pending client: readable message" grep -q 'was not approved' "$WORK/run14b.log"
chk "marker names another pending client: c7 failed in the recap" grep -Eq '^10\.98\.0\.19 +:.*failed=1' "$WORK/run14b.log"
PS_P=$(status_of "$P")
chk "marker names another pending client: that client is not active" test -n "$PS_P" -a "$PS_P" != active
# Marker back to c7's own ID: the run approves c7 and removes the marker.
set_marker swb-ans-c7 "$Q"
ap site.yml -vvv "${SET[@]}" -l 10.98.0.19 > "$WORK/run14c.log" 2>&1; echo "rc=$?"
chk "own marker restored: run green" recap_clean "$WORK/run14c.log"
chk "own marker restored: c7 is active" test "$(status_of "$Q")" = active
chk "own marker restored: c7 marker removed" sh -c "! docker exec swb-ans-c7 test -e /etc/swarmblock/.ansible-enrolled"
chk "own marker restored: other pending client still not active" test "$(status_of "$P")" != active
# Manual approval on the master, then a run: active, so nothing is approved again and the marker is removed.
docker exec "$MASTER" swarmblockctl client approve "$P" --zone default --trust 0.9 >/dev/null 2>&1
chk "manual approval on the master: c6 active" test "$(status_of "$P")" = active
ap site.yml -vvv "${SET[@]}" -l 10.98.0.18 > "$WORK/run14d.log" 2>&1; echo "rc=$?"
chk "manual approval, then a run: green" recap_clean "$WORK/run14d.log"
chk "manual approval, then a run: c6 marker removed" sh -c "! docker exec swb-ans-c6 test -e /etc/swarmblock/.ansible-enrolled"

say "phase 4e: changed client.toml is applied even when a later task fails (F7)"
# c1 keeps its identity; enforcer.toml is moved away, so the identity check fails after client.toml changed.
docker exec swb-ans-c1 mv /etc/swarmblock/enforcer.toml /root/enforcer.toml.test
svc_stamp swb-ans-c1 > "$WORK/svc-before-f7.txt"
ap site.yml -vvv -l 10.98.0.11 -e swarmblock_master_host=master.example.org -e '{"swarmblock_allowlist": ["10.97.0.0/24", "10.96.0.0/24"]}' > "$WORK/run15a.log" 2>&1; rc=$?; echo "rc=$rc"
chk "changed client.toml, later failure: run fails (rc != 0)" test "$rc" -ne 0
chk "changed client.toml, later failure: the identity check failed" grep -q 'but no /etc/swarmblock/enforcer.toml' "$WORK/run15a.log"
chk "changed client.toml is on the client" docker exec swb-ans-c1 grep -q '10.96.0.0/24' /etc/swarmblock/client.toml
svc_stamp swb-ans-c1 > "$WORK/svc-after-f7.txt"
chk "daemon restarted although the later task failed" sh -c "! diff -q $WORK/svc-before-f7.txt $WORK/svc-after-f7.txt >/dev/null"
docker exec swb-ans-c1 mv /root/enforcer.toml.test /etc/swarmblock/enforcer.toml
ap site.yml -vvv "${SET[@]}" > "$WORK/run15b.log" 2>&1; echo "rc=$?"
chk "enforcer.toml back, normal allowlist: run green" recap_clean "$WORK/run15b.log"

say "phase 5: check mode on the converged setup"
ap site.yml --check "${SET[@]}" > "$WORK/check.log" 2>&1; echo "rc=$?"
chk "check mode: no failed host" recap_clean "$WORK/check.log"
grep 'PLAY RECAP' -A7 "$WORK/check.log" | sed 's/^/  /'

say "negative tests (no host is contacted when the settings are wrong)"
ap site.yml -e swarmblock_master_host=master.example.org -e '{"swarmblock_allowlist": []}' > "$WORK/neg-allowlist.log" 2>&1; rc=$?
chk "missing allowlist: fails (rc != 0)" test "$rc" -ne 0
chk "missing allowlist: clear message" grep -q 'swarmblock_allowlist' "$WORK/neg-allowlist.log"
chk "missing allowlist: no host task ran" sh -c "! grep -qE 'TASK \\[(master|repo|client) :' $WORK/neg-allowlist.log"
ap site.yml -e swarmblock_master_host= -e '{"swarmblock_allowlist": ["10.97.0.0/24"]}' > "$WORK/neg-master.log" 2>&1; rc=$?
chk "missing master name: fails (rc != 0)" test "$rc" -ne 0
chk "missing master name: clear message" grep -q 'swarmblock_master_host' "$WORK/neg-master.log"
chk "missing master name: no host task ran" sh -c "! grep -qE 'TASK \\[(master|repo|client) :' $WORK/neg-master.log"
ap site.yml -l 10.98.0.11 -e swarmblock_master_host=master.example.org -e '{"swarmblock_allowlist": []}' > "$WORK/neg-limit.log" 2>&1; rc=$?
chk "settings checked with -l <client>: fails (rc != 0)" test "$rc" -ne 0
chk "settings checked with -l <client>: clear message" grep -q 'swarmblock_allowlist' "$WORK/neg-limit.log"
chk "settings checked with -l <client>: no host task ran" sh -c "! grep -qE 'TASK \\[(repo|client) :' $WORK/neg-limit.log"

say "Debian 12 master (no Compose v2 in the distribution)"
start_target swb-ans-m12 swb-ans-t-d12 10.98.0.16
wait_systemd swb-ans-m12
inventory "$WORK/hosts-m12.ini" 10.98.0.16
docker cp "$WORK/hosts-m12.ini" "$CTL:/w/inv-m12.ini"
docker exec "$CTL" sh -c "rm -rf /w/group_vars && cp -r $ANS/inventory/group_vars /w/group_vars"
docker exec -e ANSIBLE_REMOTE_USER=ansible -w "$ANS" "$CTL" ansible-playbook -i /w/inv-m12.ini site.yml "${SET[@]}" -e swarmblock_version=0.4.1 -e swarmblock_dry_run=true > "$WORK/neg-m12.log" 2>&1; rc=$?
chk "Debian 12 master: fails (rc != 0)" test "$rc" -ne 0
chk "Debian 12 master: clear message about Compose v2" grep -q 'No Docker Compose v2 package' "$WORK/neg-m12.log"

say "phase 6: master on Ubuntu 24.04 that is also a client (one host in both groups)"
start_target swb-ans-mu swb-ans-t-u24 10.98.0.17 -v swb-ans-mu-docker:/var/lib/docker -v swb-ans-mu-containerd:/var/lib/containerd
wait_systemd swb-ans-mu
inventory "$WORK/hosts-mu.ini" 10.98.0.17 10.98.0.17
docker cp "$WORK/hosts-mu.ini" "$CTL:/w/inv-mu.ini"
docker exec "$CTL" sh -c "rm -rf /w/group_vars && cp -r $ANS/inventory/group_vars /w/group_vars"
docker exec -e ANSIBLE_REMOTE_USER=ansible -w "$ANS" "$CTL" ansible-playbook -i /w/inv-mu.ini site.yml "${SET[@]}" -vvv > "$WORK/run10.log" 2>&1; echo "rc=$?"
chk "Ubuntu master + client: run green" recap_clean "$WORK/run10.log"
chk "Ubuntu master + client: Ubuntu 24.04" sh -c "docker exec swb-ans-mu grep -q 'VERSION_ID=\"24.04\"' /etc/os-release"
chk "Ubuntu master + client: master running" sh -c "docker exec swb-ans-mu sh -c 'cd /opt/swarmblock-master && docker compose ps --status running -q master' | grep -q ."
chk "Ubuntu master + client: the client is active" sh -c "docker exec swb-ans-mu swarmblockctl client list --zone default | grep -c active | grep -qx 1"
chk "Ubuntu master + client: enforcer dry run active" sh -c "docker exec swb-ans-mu sh -c 'runuser -u swarmblock -- swarmblock-client status -config /etc/swarmblock/client.toml' | grep -q 'dry run: active'"
docker exec -e ANSIBLE_REMOTE_USER=ansible -w "$ANS" "$CTL" ansible-playbook -i /w/inv-mu.ini site.yml "${SET[@]}" > "$WORK/run11.log" 2>&1; echo "rc=$?"
chk "Ubuntu master + client: second run green" recap_clean "$WORK/run11.log"
chk "Ubuntu master + client: second run changed=0" recap_unchanged_for "$WORK/run11.log" '10\.98\.0\.17' 1

say "documentation"
chk "README: client list shows active" grep -q 'every client: active' "$ROOT/deploy/ansible/README.md"
chk "README.de: client list shows active" grep -q 'jeder Client: active' "$ROOT/deploy/ansible/README.de.md"
chk "README: admin token renewal stated" grep -q 'renewed on a run' "$ROOT/deploy/ansible/README.md"
chk "README.de: admin token renewal stated" grep -q 'bei einem Lauf erneuert' "$ROOT/deploy/ansible/README.de.md"
chk "MASTER-DOCKER (en): status after approval is active" grep -q 'STATUS active' "$ROOT/docs/en/MASTER-DOCKER.md"
chk "no wrong STATUS approved in the docs" sh -c "! grep -rq 'STATUS approved' $ROOT/docs/en $ROOT/docs/de $ROOT/deploy/ansible/README.md $ROOT/deploy/ansible/README.de.md"
chk "Debian 12 Compose v2 sentence: QUICKSTART en" grep -q 'Debian 12 has no Docker Compose v2' "$ROOT/docs/en/QUICKSTART.md"
chk "Debian 12 Compose v2 sentence: MASTER-DOCKER en" grep -q 'Debian 12 has no Docker Compose v2' "$ROOT/docs/en/MASTER-DOCKER.md"
chk "Debian 12 Compose v2 sentence: QUICKSTART de" grep -q 'Debian 12 hat im Paketarchiv kein Paket für Docker Compose v2' "$ROOT/docs/de/QUICKSTART.md"
chk "Debian 12 Compose v2 sentence: MASTER-DOCKER de" grep -q 'Debian 12 hat im Paketarchiv kein Paket für Docker Compose v2' "$ROOT/docs/de/MASTER-DOCKER.md"

chk "backup container has no network (F4)" grep -q 'docker run --rm --network none -v swarmblock-master_master-data' "$ROOT/deploy/ansible/roles/master/tasks/main.yml"
chk "README: Docker ports and DOCKER-USER (F6, en)" grep -q 'DOCKER-USER' "$ROOT/deploy/ansible/README.md"
chk "README.de: Docker ports and DOCKER-USER (F6, de)" grep -q 'DOCKER-USER' "$ROOT/deploy/ansible/README.de.md"
chk "README: old 'open them yourself' sentence gone (F6, en)" sh -c "! grep -q 'Open 7443 and 7444 yourself' $ROOT/deploy/ansible/README.md"
chk "README.de: old 'Öffnen Sie' sentence gone (F6, de)" sh -c "! grep -q 'Öffnen Sie 7443' $ROOT/deploy/ansible/README.de.md"
chk "README.de: no formal address (F8)" sh -c "! grep -Eq '(^|[^[:alpha:]])(Sie|Ihr|Ihnen|Ihre|Ihren|Ihrem|Ihrer|Ihres|Ihnen)([^[:alpha:]]|\$)' $ROOT/deploy/ansible/README.de.md"

say "summary"
echo "failed checks: $FAILS"
[ "$FAILS" -eq 0 ]
