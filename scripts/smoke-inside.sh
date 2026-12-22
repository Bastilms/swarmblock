#!/bin/sh
# Whole-program smoke test, run inside a throwaway Alpine container with NET_ADMIN (see scripts/smoke.sh).
# Each program runs as its own process: master init, master run, api-token create, token create, client
# enroll, enforcer (nftables), daemon. The client is approved through the admin API, an attack line is appended
# to its log, and the blocked address must show in `nft list ruleset`.
#
# Usage: smoke-inside.sh BIN_DIR
set -eu

BIN=${1:?usage: smoke-inside.sh BIN_DIR}
ADMIN=127.0.0.1:7446
ORIGIN=http://$ADMIN
TARGET=185.10.0.5
LOG=/var/log/swarmblock
ROOT=/var/lib/swarmblock
ETC=/etc/swarmblock
RUN=/run/swarmblock

fail() {
	echo "SMOKE FAIL: $*" >&2
	for f in "$LOG"/*.out; do
		[ -f "$f" ] && { echo "--- $f" >&2; tail -n 30 "$f" >&2; }
	done
	exit 1
}

step() { echo "SMOKE: $*"; }

# Directories with the modes the programs expect.
for d in "$ETC" "$ROOT/master" "$ROOT/client" "$ROOT/enforcer" "$RUN" "$LOG"; do
	mkdir -p "$d" || fail "cannot create $d"
done
chmod 700 "$ROOT/master" "$ROOT/client" "$ROOT/enforcer" "$RUN"
: > "$LOG/auth.log"
chmod 644 "$LOG/auth.log"

# Enrollment as root runs as the service user; packaging creates it on a real host.
if ! id swarmblock >/dev/null 2>&1; then
	adduser -D -H -s /sbin/nologin swarmblock || fail "cannot create the service user"
fi
chown swarmblock "$ROOT/client" || fail "cannot give the service user its state directory"

step "write configuration"
printf 'smoke-passphrase-0123456789abcdef' > "$ETC/pass"
chmod 600 "$ETC/pass"

cat > "$ETC/master.toml" <<CFG
master_id = "m1"
data_dir = "$ROOT/master"
client_listen = "127.0.0.1:7443"
enroll_listen = "127.0.0.1:7444"
metrics_listen = "127.0.0.1:7445"
server_names = ["localhost", "127.0.0.1"]
enroll_public_endpoint = "localhost:7444"
passphrase_file = "$ETC/pass"
admin_listen = "$ADMIN"
admin_allowed_origins = ["$ORIGIN"]
CFG

cat > "$ETC/client.toml" <<CFG
state_dir = "$ROOT/client"
master_key_file = "$ROOT/client/master.pub"
enforcer_socket = "$RUN/enforcer.sock"
scenario_package = "$ROOT/scenarios.pkg"

[master]
url = "https://localhost:7443"
addr = "127.0.0.1:7443"
reconnect_min_secs = 1
reconnect_max_secs = 2

[sources]
files = ["$LOG/auth.log"]
CFG

cat > "$ETC/scenarios.toml" <<CFG
[[scenario]]
name = "http-exploit"
description = "smoke: structured line, local immediate block"
sources = ["file:$LOG/auth.log"]
patterns = ['^Exploit (?P<ip>[0-9a-fA-F:.]+)\$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
threshold = 1
window_secs = 600
unambiguous = true
severity = 5
CFG

step "master init"
"$BIN/swarmblock-master" init -config "$ETC/master.toml" > "$LOG/init.out" 2>&1 || fail "master init (see init.out)"

step "scenario sign"
"$BIN/swarmblock-master" scenario sign -config "$ETC/master.toml" -in "$ETC/scenarios.toml" \
	-out "$ROOT/scenarios.pkg" -version 1 > "$LOG/sign.out" 2>&1 || fail "scenario sign (see sign.out)"

step "master run"
"$BIN/swarmblock-master" run -config "$ETC/master.toml" > "$LOG/master.out" 2>&1 &
MASTER_PID=$!
i=0
until nc -z 127.0.0.1 7446 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || fail "admin API did not listen on $ADMIN"
	kill -0 "$MASTER_PID" 2>/dev/null || fail "master exited (see master.out)"
	sleep 0.1
done

step "api-token create"
TOKEN=$("$BIN/swarmblock-master" api-token create -config "$ETC/master.toml" -name smoke -ttl 1h \
	2> "$LOG/api-token.out") || fail "api-token create (see api-token.out)"
case "$TOKEN" in swbt1.*) ;; *) fail "api-token create printed no token" ;; esac

step "zone z1"
code=$(curl -s -o "$LOG/zone.out" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
	-H "Origin: $ORIGIN" -H 'Content-Type: application/json' -d '{"zone_id":"z1"}' "http://$ADMIN/api/v1/zones")
[ "$code" = 200 ] || [ "$code" = 201 ] || fail "create zone: HTTP $code (see zone.out)"

step "enrollment token"
"$BIN/swarmblock-master" token create -config "$ETC/master.toml" -zone z1 -kind client -ttl 1h \
	> "$LOG/token.txt" 2> "$LOG/token.out" || fail "token create (see token.out)"

step "client enroll"
ENROLL=$("$BIN/swarmblock-client" enroll -config "$ETC/client.toml" -token-file "$LOG/token.txt" 2>"$LOG/enroll.out") \
	|| fail "client enroll (see enroll.out)"
CLIENT_ID=$(echo "$ENROLL" | sed -n 's/.*as client \([0-9a-f]*\) in zone.*/\1/p')
[ -n "$CLIENT_ID" ] || fail "enroll printed no client id: $ENROLL"
[ -s "$ROOT/client/master.pub" ] || fail "enroll did not write the master key to $ROOT/client/master.pub"

# The enforcer accepts only the daemon's user on its socket; the directory must let that user in.
SERVICE_UID=$(id -u swarmblock)
chown root:swarmblock "$RUN"
chmod 750 "$RUN"

step "enforcer config"
cat > "$ETC/enforcer.toml" <<CFG
zone_id = "z1"
client_id = "$CLIENT_ID"
master_public_key_file = "$ROOT/client/master.pub"
backend = "nftables"
state_dir = "$ROOT/enforcer"
master_endpoints = ["127.0.0.1:7443"]

[ipc]
socket_path = "$RUN/enforcer.sock"
peer_uid = $SERVICE_UID
CFG

step "enforcer start"
"$BIN/swarmblock-client" enforcer -config "$ETC/enforcer.toml" > "$LOG/enforcer.out" 2>&1 &
ENFORCER_PID=$!
i=0
until [ -S "$RUN/enforcer.sock" ]; do
	i=$((i + 1))
	[ "$i" -lt 100 ] || fail "enforcer socket did not appear (see enforcer.out)"
	kill -0 "$ENFORCER_PID" 2>/dev/null || fail "enforcer exited (see enforcer.out)"
	sleep 0.1
done

# The daemon runs as the service user (it owns the state), the enforcer as root.
# The enforcer creates the socket 0660 root:root. Its group is set here, as a service unit would do: the enforcer
# has no option for the group of its socket (see the report of the smoke test).
chgrp swarmblock "$RUN/enforcer.sock" || fail "cannot give the socket to the service group"

step "daemon start"
su -s /bin/sh swarmblock -c "exec $BIN/swarmblock-client daemon -config $ETC/client.toml" > "$LOG/daemon.out" 2>&1 &
DAEMON_PID=$!

step "approve client $CLIENT_ID through the admin API"
code=$(curl -s -o "$LOG/approve.out" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
	-H "Origin: $ORIGIN" -H 'Content-Type: application/json' -d '{}' \
	"http://$ADMIN/api/v1/zones/z1/clients/$CLIENT_ID/approve")
[ "$code" = 200 ] || fail "approve: HTTP $code (see approve.out)"

# The tailer starts at the end of the log, so lines written before the daemon is up are not read. A pending client
# gets 401 from the master; wait until the daemon is approved and connected before the attack line.
step "wait for the daemon to reach the master"
i=0
until grep -q "master reachable" "$LOG/daemon.out" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 150 ] || fail "daemon did not reach the master after approval (see daemon.out)"
	kill -0 "$DAEMON_PID" 2>/dev/null || fail "daemon exited (see daemon.out)"
	sleep 0.2
done

step "attack line for $TARGET"
echo "Exploit $TARGET" >> "$LOG/auth.log"

step "wait for the block in nftables"
i=0
until nft list ruleset 2>/dev/null | grep -q "$TARGET"; do
	i=$((i + 1))
	[ "$i" -lt 150 ] || { nft list ruleset > "$LOG/ruleset.out" 2>&1; fail "$TARGET not in nft ruleset (see ruleset.out, daemon.out, enforcer.out)"; }
	sleep 0.2
done
nft list ruleset
step "OK: $TARGET is blocked by the enforcer"

kill "$DAEMON_PID" "$ENFORCER_PID" "$MASTER_PID" 2>/dev/null || true
wait 2>/dev/null || true
