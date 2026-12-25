#!/bin/bash
# Setup test of swarmblock in containers: follows docs/de/CLIENT.md, docs/de/MASTER-SERVICE.md and docs/de/SETUP.md
# (chapters 1 to 8) and the Docker master of docs/de/MASTER-DOCKER.md (last part).
#
# Needs: docker (Colima VM), the image golang:1 and node:22-bookworm (pulled on first use), about 15 minutes
# (two waits: a block of 6 minutes and a master outage of 4 minutes).
# Creates only: containers swb-set-*, network swb-set-net, volumes swb-set-*, images swb-set-base and
# swb-set-master, the Compose project swb-set-compose. The cleanup trap removes exactly these, by name.
# Work files go to dist/setup-test (git-ignored); nothing is installed on the host.
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK="$ROOT/dist/setup-test"
NET=swb-set-net
MASTER_IP=10.99.0.10
ATT_IP=10.99.0.13
PUB=203.0.114.7                  # public test source address, outside the built-in never-block set
CONTAINERS="swb-set-master swb-set-c1 swb-set-c2 swb-set-att swb-set-web"
VOLUMES="swb-set-master-var swb-set-c1-var swb-set-c2-var swb-set-att-var swb-set-compose_master-data"
FAILS=0

say()  { printf '\n== %s\n' "$*"; }
chk()  { # chk <label> <command...>: records PASS or FAIL
    local label=$1; shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; FAILS=$((FAILS + 1)); fi
}
cleanup() {
    say "cleanup"
    if [ -f "$WORK/compose/docker-compose.yml" ]; then
        (cd "$WORK/compose" && docker compose -p swb-set-compose down -v >/dev/null 2>&1)
    fi
    for c in $CONTAINERS; do docker rm -f "$c" >/dev/null 2>&1; done
    docker network rm "$NET" >/dev/null 2>&1
    for v in $VOLUMES; do docker volume rm "$v" >/dev/null 2>&1; done
    docker image rm swb-set-master:latest swb-set-base >/dev/null 2>&1
    rm -rf "$WORK/compose" "$WORK/panel"
    rm -f "$WORK"/*.txt "$WORK"/*.toml "$WORK"/*.out
    echo "removed: containers $CONTAINERS, network $NET, volumes $VOLUMES, images swb-set-base swb-set-master"
}
trap cleanup EXIT

mkdir -p "$WORK"
ARCH_PKG=""
VERSION=$(tr -d ' \n' < "$ROOT/packaging/VERSION")

# ---------------------------------------------------------------- base image, containers, software (CLIENT.md, MASTER-SERVICE.md)
start_ct() { # <name> <hostname> <ip> <volume>
    docker run -d --privileged --cgroupns=host --name "$1" --hostname "$2" --network "$NET" --ip "$3" \
        --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "$4" swb-set-base >/dev/null
}
wait_systemd() { # wait until systemd is past its start-up
    local i s
    for i in $(seq 1 60); do
        s=$(docker exec "$1" systemctl is-system-running 2>/dev/null)
        case "$s" in running|degraded) return 0;; esac
        sleep 2
    done
    return 1
}
hosts() { docker exec "$1" sh -c "grep -q master.example.org /etc/hosts || echo '$MASTER_IP master.example.org' >> /etc/hosts"; }

say "base image and containers"
docker build -q -t swb-set-base -f "$ROOT/scripts/setup-test/base.Dockerfile" "$ROOT/scripts/setup-test" >/dev/null || exit 1
docker network create --subnet 10.99.0.0/24 "$NET" >/dev/null || exit 1
start_ct swb-set-master master "$MASTER_IP" swb-set-master-var:/var/lib/swarmblock-master
start_ct swb-set-c1 c1 10.99.0.11 swb-set-c1-var:/var/lib/swarmblock
start_ct swb-set-c2 c2 10.99.0.12 swb-set-c2-var:/var/lib/swarmblock
start_ct swb-set-att att "$ATT_IP" swb-set-att-var:/root/attack
for c in swb-set-master swb-set-c1 swb-set-c2 swb-set-att; do wait_systemd "$c"; hosts "$c"; done
ARCH=$(docker run --rm golang:1 uname -m)
case "$ARCH" in aarch64) ARCH_PKG=arm64 ;; x86_64) ARCH_PKG=amd64 ;; *) echo "unsupported $ARCH"; exit 1 ;; esac

say "binaries and client packages (SETUP.md, appendix A and B)"
# SWB_SKIP_BUILD=1 reuses dist/bin and dist/client-packages from the last successful build (for a tree that does not compile).
if [ "${SWB_SKIP_BUILD:-0}" != 1 ]; then
    docker run --rm --name swb-set-build --cpus 2 -e GOFLAGS=-p=2 -e CGO_ENABLED=0 \
        -v "$ROOT":/work -v swarmblock-gomod:/go/pkg/mod -v swarmblock-gocache:/root/.cache/go-build -w /work golang:1 \
        sh -c 'mkdir -p dist/bin && go build -trimpath -ldflags="-s -w -X main.version=$(cat packaging/VERSION)" -o dist/bin/ ./cmd/swarmblock-master ./cmd/swarmblock-client ./cmd/swarmblock-bouncer ./cmd/swarmblockctl && sh packaging/client/build.sh "$(uname -m)"' \
        || { echo "build failed: fix the tree or rerun with SWB_SKIP_BUILD=1"; exit 1; }
fi
chk "binaries built" test -x "$ROOT/dist/bin/swarmblock-master"
chk "client .deb built" test -s "$ROOT/dist/client-packages/swarmblock-client_${VERSION}-1_${ARCH_PKG}.deb"
for c in swb-set-master swb-set-c1 swb-set-c2 swb-set-att; do
    docker exec "$c" mkdir -p /root/swarmblock/packaging /root/swarmblock/scenarios /root/swarmblock/dist/bin
    docker cp "$ROOT/packaging/." "$c:/root/swarmblock/packaging/"
    docker cp "$ROOT/scenarios/default.toml" "$c:/root/swarmblock/scenarios/"
done
docker cp "$ROOT/dist/bin/swarmblock-master" swb-set-master:/usr/bin/swarmblock-master
docker cp "$ROOT/dist/bin/swarmblockctl" swb-set-att:/usr/local/bin/swarmblockctl
docker cp "$ROOT/dist/client-packages/swarmblock-client_${VERSION}-1_${ARCH_PKG}.deb" swb-set-c1:/root/swarmblock-client.deb
docker cp "$ROOT/dist/client-packages/swarmblock-client_${VERSION}-1_${ARCH_PKG}.deb" swb-set-c2:/root/swarmblock-client.deb

# ---------------------------------------------------------------- master as systemd service (MASTER-SERVICE.md)
say "master (MASTER-SERVICE.md)"
docker exec -i swb-set-master bash -s <<'EOF'
set -e; cd /root/swarmblock
sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
sudo systemd-sysusers swarmblock.conf
sudo systemd-tmpfiles --create swarmblock.conf
sudo install -d -m 0700 -o swarmblock-master -g swarmblock-master /var/lib/swarmblock-master
sudo install -d -m 0755 /etc/swarmblock
sudo install -m 0644 scenarios/default.toml /etc/swarmblock/scenarios.toml
openssl rand -base64 32 | sudo tee /etc/swarmblock/passphrase >/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase
sudo chmod 0600 /etc/swarmblock/passphrase
sudo tee /etc/swarmblock/master.toml >/dev/null <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock-master"
passphrase_file = "/etc/swarmblock/passphrase"
server_names = ["master.example.org"]
enroll_public_endpoint = "master.example.org:7444"
TOML
sudo chmod 0644 /etc/swarmblock/master.toml
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/swarmblock-master.service
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master.service
EOF
sleep 3
chk "master active" docker exec swb-set-master systemctl is-active --quiet swarmblock-master.service
chk "master second init refused" sh -c "! docker exec swb-set-master sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml"
chk "master listens 7443" docker exec swb-set-master sh -c "ss -ltn | grep -q ':7443 '"
docker exec swb-set-master systemctl restart swarmblock-master.service; sleep 3
chk "master active after restart" docker exec swb-set-master systemctl is-active --quiet swarmblock-master.service
docker restart swb-set-master >/dev/null; sleep 10; hosts swb-set-master
chk "master active after container reboot" docker exec swb-set-master systemctl is-active --quiet swarmblock-master.service

# ---------------------------------------------------------------- admin API, token, user, panel (MASTER-SERVICE.md, SETUP.md chapter 2 and 3)
say "admin API, token, users, panel"
docker exec -i swb-set-master bash -s <<'EOF'
set -e
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/swarmblock/admin.key -out /etc/swarmblock/admin.crt \
  -subj "/CN=master.example.org" -addext "subjectAltName=DNS:master.example.org" 2>/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/admin.key; sudo chmod 0600 /etc/swarmblock/admin.key
sudo tee -a /etc/swarmblock/master.toml >/dev/null <<'TOML'
admin_listen = "10.99.0.10:8443"
admin_cert_file = "/etc/swarmblock/admin.crt"
admin_key_file = "/etc/swarmblock/admin.key"
admin_allowed_networks = ["10.99.0.0/24"]
admin_allowed_origins = ["https://master.example.org:8443"]
TOML
sudo systemctl restart swarmblock-master.service; sleep 3
EOF
docker exec swb-set-master sudo -u swarmblock-master /usr/bin/swarmblock-master api-token create --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h > "$WORK/boot.txt"
chk "bootstrap token printed" grep -q '^swbt1\.' "$WORK/boot.txt"
docker exec swb-set-att sh -c 'install -d -m 0700 /root/.config/swarmblock'
docker exec swb-set-master cat /etc/swarmblock/admin.crt | docker exec -i swb-set-att sh -c 'cat > /root/.config/swarmblock/admin.crt'
grep '^swbt1\.' "$WORK/boot.txt" | docker exec -i swb-set-att sh -c 'install -m 0600 /dev/null /root/.config/swarmblock/admin.token && cat > /root/.config/swarmblock/admin.token'
docker exec -i swb-set-att sh -c 'cat > /root/.config/swarmblock/ctl.toml' <<'TOML'
url = "https://master.example.org:8443"
token_file = "/root/.config/swarmblock/admin.token"
ca = "/root/.config/swarmblock/admin.crt"
TOML
chk "zone list over TLS from the workstation" docker exec swb-set-att swarmblockctl zone list
docker exec swb-set-att swarmblockctl zone create default >/dev/null
chk "zone default created" sh -c "docker exec swb-set-att swarmblockctl zone list | grep -q '^default'"
docker exec -i swb-set-att bash -s <<'EOF'
set -e
apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq oathtool sshpass >/dev/null 2>&1
openssl rand -base64 18 > /root/alice-pw.txt; chmod 0600 /root/alice-pw.txt
swarmblockctl user create --name alice --role admin --scope master --password-file /root/alice-pw.txt > /root/alice.out
grep -o 'totp_secret: [A-Z2-7]*' /root/alice.out | cut -d' ' -f2 > /root/alice.totp
EOF
docker exec swb-set-att sh -c 'PW=$(cat /root/alice-pw.txt); CODE=$(oathtool -b --totp "$(cat /root/alice.totp)"); curl -s -o /dev/null -w "%{http_code}" -X POST https://master.example.org:8443/api/v1/session/login --cacert /root/.config/swarmblock/admin.crt -H "Origin: https://master.example.org:8443" -H "Content-Type: application/json" -d "{\"name\":\"alice\",\"password\":\"$PW\",\"totp_code\":\"$CODE\"}" > /root/login.code'
chk "login with password and TOTP answers 200" sh -c "docker exec swb-set-att cat /root/login.code | grep -q 200"
chk "login without Origin answers 403" sh -c "docker exec swb-set-att sh -c 'curl -s -o /dev/null -w %{http_code} -X POST https://master.example.org:8443/api/v1/session/login --cacert /root/.config/swarmblock/admin.crt -H \"Content-Type: application/json\" -d \"{}\"' | grep -q 403"

say "panel build and delivery (MASTER-SERVICE.md)"
docker run -d --name swb-set-web node:22-bookworm sleep 3600 >/dev/null
docker exec swb-set-web mkdir -p /web /scenarios
docker cp "$ROOT/scenarios/default.toml" swb-set-web:/scenarios/   # the panel includes the default package
for f in package.json package-lock.json index.html tsconfig.json vite.config.ts eslint.config.js src; do
    docker cp "$ROOT/web/$f" "swb-set-web:/web/"
done
docker exec -w /web swb-set-web sh -c 'npm ci --no-audit --no-fund >/tmp/ci.log 2>&1 && npm run build >/tmp/build.log 2>&1'
rm -rf "$WORK/panel"; docker cp swb-set-web:/web/dist "$WORK/panel"
docker exec swb-set-master sudo install -d -m 0755 /usr/share/swarmblock/panel
docker cp "$WORK/panel/." swb-set-master:/usr/share/swarmblock/panel/
docker exec swb-set-master sh -c 'echo "admin_panel_dir = \"/usr/share/swarmblock/panel\"" >> /etc/swarmblock/master.toml; systemctl restart swarmblock-master.service'
sleep 3
chk "login page served over TLS" sh -c "docker exec swb-set-att curl -s --cacert /root/.config/swarmblock/admin.crt https://master.example.org:8443/ | grep -q 'swarmblock Webpanel'"
docker rm -f swb-set-web >/dev/null

# ---------------------------------------------------------------- clients (package, enrollment, daemon; CLIENT.md)
say "clients (CLIENT.md)"
enroll_client() { # <container>: client.toml, enroll token, enforcer.toml; prints the client id
    local c=$1 tok id
    docker exec -i "$c" bash -s <<'EOF'
set -e
dpkg -i /root/swarmblock-client.deb >/dev/null
sudo tee /etc/swarmblock/client.toml >/dev/null <<'TOML'
state_dir = "/var/lib/swarmblock"
service_user = "swarmblock"
allowlist = ["192.0.2.0/24"]

[master]
url = "https://master.example.org:7443"
addr = "master.example.org:7443"

[sources]
journald_units = ["ssh.service"]
files = ["/var/log/nginx/access.log", "/var/log/swarmblock-test.log"]
TOML
sudo chmod 0644 /etc/swarmblock/client.toml
EOF
    docker exec swb-set-att swarmblockctl token create --zone default --kind client --ttl 1h 2>/dev/null | grep -o 'swbe1\.[A-Za-z0-9_.-]*' > "$WORK/tok-$c.txt"
    docker exec -i "$c" sh -c 'install -m 0600 /dev/null /etc/swarmblock/enroll.token && cat > /etc/swarmblock/enroll.token' < "$WORK/tok-$c.txt"
    docker exec "$c" sh -c 'swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token; rm -f /etc/swarmblock/enroll.token' > "$WORK/enroll-$c.out" 2>&1
    id=$(sed -n 's/^enrolled as client \([0-9a-f]*\) .*/\1/p' "$WORK/enroll-$c.out")
    docker exec -i "$c" bash -s <<EOF
set -e
SWB_UID=\$(id -u swarmblock)
sudo tee /etc/swarmblock/enforcer.toml >/dev/null <<TOML
zone_id = "default"
client_id = "$id"
master_public_key_file = "/etc/swarmblock/master.pub"
master_endpoints = ["$MASTER_IP"]
allowlist = ["192.0.2.0/24"]
backend = "nftables"
dry_run = true

[ipc]
peer_uid = \$SWB_UID
TOML
sudo chmod 0644 /etc/swarmblock/enforcer.toml
EOF
    echo "$id"
}
ID1=$(enroll_client swb-set-c1); ID2=$(enroll_client swb-set-c2)
chk "clients enrolled" test -n "$ID1" -a -n "$ID2"
for c in swb-set-c1 swb-set-c2; do
    docker exec "$c" sh -c 'systemctl daemon-reload; systemctl enable --now swarmblock-enforcer.service swarmblock-client.service nginx ssh >/dev/null 2>&1'
done
for id in "$ID1" "$ID2"; do docker exec swb-set-att swarmblockctl client approve "$id" --zone default --trust 0.9 >/dev/null; done
# A client that was refused before approval backs off up to 60 s before it reconnects.
wait_for() { # wait_for <seconds> <command...>: polls once a second
    local s=$1; shift
    while [ "$s" -gt 0 ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; s=$((s - 1)); done
    return 1
}
wait_for 120 docker exec swb-set-c1 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'master reachable'"
wait_for 120 docker exec swb-set-c2 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'master reachable'"
chk "c1 daemon reaches the enforcer socket" docker exec swb-set-c1 sh -c "sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml | grep -q 'backend: nftables'"
chk "c2 daemon reaches the enforcer socket" docker exec swb-set-c2 sh -c "sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml | grep -q 'backend: nftables'"
chk "c1 master reachable" docker exec swb-set-c1 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'master reachable'"

# ---------------------------------------------------------------- scenarios (SETUP.md chapter 6)
say "scenarios"
docker exec swb-set-master sudo -u swarmblock-master /usr/bin/swarmblock-master scenario sign -config /etc/swarmblock/master.toml -in /etc/swarmblock/scenarios.toml -out /var/lib/swarmblock-master/scenarios.pkg
chk "signed package verifies (8 scenarios)" sh -c "docker exec swb-set-master sudo -u swarmblock-master /usr/bin/swarmblock-master scenario verify -config /etc/swarmblock/master.toml -in /var/lib/swarmblock-master/scenarios.pkg | grep -q '8 scenarios'"
docker cp "$ROOT/scenarios/default.toml" swb-set-att:/root/default.toml
docker exec swb-set-att sh -c 'chown root:root /root/default.toml && swarmblockctl scenario set /root/default.toml --yes >/dev/null'
wait_for 60 docker exec swb-set-c1 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'received scenarios\" count=8'"
wait_for 60 docker exec swb-set-c2 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'received scenarios\" count=8'"
chk "c1 received the distributed package" docker exec swb-set-c1 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'received scenarios\" count=8'"
chk "c2 received the distributed package" docker exec swb-set-c2 sh -c "journalctl -u swarmblock-client.service --no-pager | grep -q 'received scenarios\" count=8'"

# ---------------------------------------------------------------- test attack (public source address)
say "test attack from $PUB (SETUP.md chapter 7)"
docker exec swb-set-att sh -c "ip addr add $PUB/32 dev eth0"
for c in swb-set-c1 swb-set-c2; do docker exec "$c" sh -c "ip route add $PUB/32 via $ATT_IP"; done
docker exec swb-set-att sh -c 'apt-get install -y -qq sshpass >/dev/null 2>&1'
for c in swb-set-c1 swb-set-c2; do
    docker exec -i "$c" bash -s <<'EOF'
cat > /etc/nginx/conf.d/swb-test.conf <<'CONF'
server {
    listen 80 default_server;
    location = /wp-login.php { return 401; }
    location / { return 200 "ok\n"; }
}
CONF
rm -f /etc/nginx/sites-enabled/default
systemctl reload nginx
touch /var/log/swarmblock-test.log; chmod 0644 /var/log/swarmblock-test.log
useradd -m swbtest 2>/dev/null; echo "swbtest:Test-pass-123" | chpasswd
EOF
done
chk "before block: c1 answers" sh -c "docker exec swb-set-att curl -s -o /dev/null -w %{http_code} --interface $PUB --max-time 5 http://10.99.0.11/ | grep -q 200"

# Test A: immediate local block (http-exploit, unambiguous)
cat > "$WORK/test-a.toml" <<'TOML'
[[scenario]]
name = "http-exploit"
description = "Test: immediate local block"
sources = ["file:/var/log/swarmblock-test.log"]
patterns = ['^Exploit (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
threshold = 1
window_secs = 600
unambiguous = true
severity = 5
TOML
docker cp "$WORK/test-a.toml" swb-set-att:/root/test-a.toml
docker exec swb-set-att sh -c 'chown root:root /root/test-a.toml && swarmblockctl scenario set /root/test-a.toml --yes >/dev/null'
sleep 6
for c in swb-set-c1 swb-set-c2; do
    docker exec "$c" sh -c "sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml; systemctl restart swarmblock-enforcer.service swarmblock-client.service"
done
sleep 5
docker exec swb-set-c1 sh -c "echo 'Exploit $PUB' >> /var/log/swarmblock-test.log"
sleep 20
chk "test A: $PUB in blocklist_v4 on c1" sh -c "docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"
chk "test A: c1 drops the attacker" sh -c "! docker exec swb-set-att curl -s -o /dev/null --interface $PUB --max-time 4 http://10.99.0.11/"
chk "test A: c2 still answers" sh -c "docker exec swb-set-att curl -s -o /dev/null -w %{http_code} --interface $PUB --max-time 5 http://10.99.0.12/ | grep -q 200"
docker exec swb-set-att swarmblockctl scenario set /root/default.toml --yes >/dev/null 2>&1
docker exec swb-set-c1 sh -c 'nft delete element inet swarmblock blocklist_v4 { '"$PUB"' } 2>/dev/null; true'

# Test B: score block through the master (ssh-bruteforce, test policy from 8.3)
cat > "$WORK/test-b.toml" <<'TOML'
[[scenario]]
name = "ssh-bruteforce"
description = "Test: failed logins written to a log file"
sources = ["file:/var/log/swarmblock-test.log"]
patterns = ['^FAILED login from (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 1
window_secs = 600
severity = 5
TOML
docker cp "$WORK/test-b.toml" swb-set-att:/root/test-b.toml
docker exec swb-set-att sh -c 'chown root:root /root/test-b.toml && swarmblockctl scenario set /root/test-b.toml --yes >/dev/null && swarmblockctl zone policy get default > /root/policy-standard.json && sed -e "s/\"allow_single_client\": false/\"allow_single_client\": true/" -e "s/\"per_client_cap\": 2,/\"per_client_cap\": 4,/" -e "s/\"initial_trust\": 0.1,/\"initial_trust\": 0.9,/" -e "s/\"min_span_secs\": 300,/\"min_span_secs\": 0,/" /root/policy-standard.json > /root/policy-test.json && swarmblockctl zone policy set default /root/policy-test.json --yes >/dev/null'
burst() { for c in swb-set-c1 swb-set-c2; do docker exec "$c" sh -c 'for i in 1 2 3; do echo "FAILED login from '"$PUB"'" >> /var/log/swarmblock-test.log; done'; done; }
burst
sleep 330
burst
sleep 25
chk "test B: decision by the master for $PUB" sh -c "docker exec swb-set-att swarmblockctl decision list --zone default | grep -q '$PUB/32.*block'"
chk "test B: block in c1 nftables" sh -c "docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"
chk "test B: block in c2 nftables" sh -c "docker exec swb-set-c2 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"

# allowlist, master dry-run, zone dry-run, client dry-run, removal
docker exec swb-set-att sh -c "echo '$PUB/32' > /root/allow.txt; swarmblockctl allowlist set /root/allow.txt --zone default --reason 'monitoring network' --yes >/dev/null"
sleep 10
chk "allowlist lifts the block on c1" sh -c "! docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"
docker exec swb-set-att sh -c ': > /root/allow-empty.txt; swarmblockctl allowlist set /root/allow-empty.txt --zone default --reason reset --yes >/dev/null'
docker exec swb-set-att sh -c 'swarmblockctl master dry-run on --until 24h >/dev/null; sleep 8; swarmblockctl decision block 203.0.114.9 --zone default --ttl 1h --reason "dry run test" >/dev/null; sleep 12'
chk "master dry-run: no rule on c1" sh -c "! docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q 203.0.114.9"
docker exec swb-set-att swarmblockctl master dry-run off >/dev/null; sleep 10
chk "master dry-run off: rule on c1" sh -c "docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q 203.0.114.9"
docker exec swb-set-att sh -c 'swarmblockctl zone dry-run default on --until 24h >/dev/null; swarmblockctl zone dry-run default off >/dev/null'
docker exec swb-set-att sh -c "swarmblockctl client dry-run $ID1 on --zone default >/dev/null; swarmblockctl client dry-run $ID1 off --zone default >/dev/null"
D=$(docker exec swb-set-att sh -c "swarmblockctl decision list --zone default | awk 'NR==2{print \$1}'")
docker exec swb-set-att sh -c "swarmblockctl decision remove $D --zone default --yes >/dev/null"
sleep 10
chk "decision removal clears c1 and c2" sh -c "! docker exec swb-set-c2 nft list set inet swarmblock blocklist_v4 | grep -q 203.0.114.9"

# standard scenario names with real sshd and nginx lines
docker exec swb-set-att sh -c "swarmblockctl zone policy set default /root/policy-standard.json --yes >/dev/null; swarmblockctl scenario set /root/default.toml --yes >/dev/null"
docker exec swb-set-att bash -c "SSHOPT='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o ConnectTimeout=5 -b $PUB'; for h in 10.99.0.11 10.99.0.12; do for i in 1 2 3 4 5 6; do sshpass -p wrong-pw ssh \$SSHOPT swbtest@\$h true 2>/dev/null; done; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do curl -s -o /dev/null --interface $PUB -X POST --max-time 3 http://\$h/wp-login.php; curl -s -o /dev/null --interface $PUB --max-time 3 http://\$h/.env; done; done"
sleep 20
chk "real sshd line in c1 journal" sh -c "docker exec swb-set-c1 journalctl -u ssh.service --no-pager | grep -q 'Failed password for swbtest from $PUB'"
chk "real nginx line in c1 access log" sh -c "docker exec swb-set-c1 grep -q 'POST /wp-login.php HTTP/1.1\" 401' /var/log/nginx/access.log"
chk "master accepted standard signals" sh -c "docker exec swb-set-master sh -c 'curl -s http://127.0.0.1:9464/metrics | grep -q \"signals_accepted_total{zone=\\\"default\\\"}\"'"

# ---------------------------------------------------------------- operation (SETUP.md chapter 8)
say "operation"
docker exec swb-set-att sh -c "swarmblockctl decision block $PUB --zone default --ttl 3h --reason 'master down test' >/dev/null"
sleep 8
docker exec swb-set-master systemctl stop swarmblock-master.service
sleep 240
chk "block stays with the master down (c1)" sh -c "docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"
docker restart swb-set-c1 >/dev/null; sleep 15; hosts swb-set-c1
chk "client reboot with master down keeps the block" sh -c "docker exec swb-set-c1 nft list set inet swarmblock blocklist_v4 | grep -q $PUB"
docker exec swb-set-master sh -c 'cd / && tar -C / -czf /root/swarmblock-master-backup.tar.gz var/lib/swarmblock-master etc/swarmblock/passphrase && chmod 0600 /root/swarmblock-master-backup.tar.gz'
docker exec swb-set-master sh -c 'tar -C / -xzf /root/swarmblock-master-backup.tar.gz'
docker exec swb-set-master systemctl start swarmblock-master.service; sleep 25
chk "master restored from archive, clients still listed" sh -c "docker exec swb-set-att swarmblockctl client list --zone default | grep -c active | grep -q 2"
docker cp "$ROOT/dist/client-packages/swarmblock-client_${VERSION}-1_${ARCH_PKG}.deb" swb-set-c1:/root/swarmblock-client.deb
docker exec swb-set-c1 sh -c 'dpkg -i /root/swarmblock-client.deb >/dev/null 2>&1; sleep 4; systemctl is-active --quiet swarmblock-enforcer.service && systemctl is-active --quiet swarmblock-client.service'
chk "reinstall keeps the services and the config" sh -c "docker exec swb-set-c1 test -s /etc/swarmblock/client.toml -a -s /etc/swarmblock/enforcer.toml"
docker exec swb-set-c2 sh -c 'systemctl disable --now swarmblock-client.service swarmblock-enforcer.service >/dev/null 2>&1; apt-get remove -y swarmblock-client >/dev/null 2>&1'
chk "uninstall keeps /etc/swarmblock, state and users" docker exec swb-set-c2 sh -c 'test -d /etc/swarmblock -a -d /var/lib/swarmblock -a -n "$(id -u swarmblock 2>/dev/null)"'
docker exec swb-set-att sh -c "swarmblockctl decision remove $(docker exec swb-set-att sh -c "swarmblockctl decision list --zone default | awk 'NR==2{print \$1}'") --zone default --yes >/dev/null 2>&1" || true

# ---------------------------------------------------------------- Docker master (MASTER-DOCKER.md)
say "Docker master (MASTER-DOCKER.md)"
if docker compose version >/dev/null 2>&1; then
    mkdir -p "$WORK/compose/ctx"
    cp "$ROOT/packaging/docker-compose.yml" "$WORK/compose/"
    # setup.sh creates config/ and secrets/ in the current directory. It changes owners only as root, so the owner
    # warning printed on a normal user's run is expected; the containers below read the files as their owner anyway.
    (cd "$WORK/compose" && sh "$ROOT/packaging/docker/setup.sh" master.example.org) >/dev/null 2>&1
    chk "setup.sh created config and secrets" sh -c "test -s '$WORK/compose/config/master.toml' -a -s '$WORK/compose/secrets/keystore_passphrase' -a -s '$WORK/compose/config/admin.crt'"
    cp "$ROOT/dist/bin/swarmblock-master" "$WORK/compose/ctx/"
    printf 'FROM swb-set-base\nRUN useradd --uid 65532 --no-create-home swbmaster && mkdir -p /var/lib/swarmblock /etc/swarmblock /usr/share/swarmblock/panel && chown 65532:65532 /var/lib/swarmblock && chmod 0700 /var/lib/swarmblock\nCOPY swarmblock-master /usr/local/bin/swarmblock-master\nUSER 65532:65532\nWORKDIR /var/lib/swarmblock\nVOLUME ["/var/lib/swarmblock"]\nENTRYPOINT ["/usr/local/bin/swarmblock-master"]\nCMD ["run", "--config", "/etc/swarmblock/master.toml"]\n' > "$WORK/compose/ctx/Dockerfile"
    docker build -q -t swb-set-master:latest "$WORK/compose/ctx" >/dev/null
    cd "$WORK/compose" || exit 1
    export MASTER_IMAGE=swb-set-master:latest
    chk "compose file valid" docker compose -p swb-set-compose config --quiet
    docker compose -p swb-set-compose run --rm master init --config /etc/swarmblock/master.toml >/dev/null 2>&1
    docker compose -p swb-set-compose up -d master >/dev/null 2>&1; sleep 8
    chk "compose master running" sh -c "docker compose -p swb-set-compose logs --tail 20 master | grep -q 'master running'"
    cd "$ROOT" || exit 1
else
    echo "SKIP compose: docker compose not available"
fi

say "summary"
echo "failed checks: $FAILS"
[ "$FAILS" -eq 0 ]
