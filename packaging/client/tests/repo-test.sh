#!/bin/sh
# Repository test of the swarmblock-client and swarmblockctl packages, as users get them from the Forgejo package registry.
#
# What it does (all in Docker, all named swb-client-repo-*, everything removed at the end):
#   1. builds the packages and the macOS binaries of packaging/VERSION with packaging/client/build.sh, and a test-only
#      next patch version from a copy of the tree (the copy is never published outside the test),
#   2. starts a real Forgejo (pinned image, SQLite) on an internal Docker network, behind a TLS front that
#      answers for git.ar21.de with a test CA; creates a test owner "sebleh" and repository "swarmblock",
#   3. publishes the version of the tree with packaging/client/publish.sh (the real script, in the alpine image of the pipeline),
#   4. starts systemd guests (Debian 12, Ubuntu 24.04, Rocky Linux 9) that map git.ar21.de to the TLS front,
#      and runs the repository and install commands of docs/en/CLIENT.md, section "Set up the package repository", as the guide prints them,
#   5. checks the install, the refusal of changed metadata and packages, publishes the next version,
#      upgrades the guests, removes the packages (and purges the client on Debian/Ubuntu).
#
# Nothing is published outside this test. The publish container and Forgejo are on an internal network
# (no route out); guests also join the default bridge, but only for the distribution mirrors.
#
# Usage: packaging/client/tests/repo-test.sh            (from the repository root, or via `make client-packages-repo-test`)
# Environment: DOCKER (default: docker). Needs openssl and a running Docker daemon.
# The images debian:12-slim, ubuntu:24.04, rockylinux:9 and the Forgejo image are pulled if missing and are
# NOT removed by this script (they are shared); remove them by hand when they are no longer needed.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
TESTS=$ROOT/packaging/client/tests
DOCKER=${DOCKER:-docker}
GO_IMAGE=golang:1.27.5-trixie
FORGEJO_IMAGE=codeberg.org/forgejo/forgejo:15.0.14
NGINX_IMAGE=nginx:alpine
ALPINE_IMAGE=alpine:3.22
PFX=swb-client-repo
NET=$PFX-int
WORK=$ROOT/dist/client-repo-test
REGISTRY_OWNER=sebleh
REGISTRY_REPO=swarmblock
OLD=$(tr -d ' \n' < "$ROOT/packaging/VERSION")
NEW=${OLD%.*}.$((${OLD##*.} + 1))
GUESTS="deb12 ubu2404 rocky9"

fail() {
    echo "repo-test: FAIL: $*" >&2
    exit 1
}

say() {
    echo "repo-test: $*"
}

# Removes every container, the network and the volume of this test, and the work directory.
cleanup() {
    rc=$?
    for c in $($DOCKER ps -aq --filter "name=^$PFX-" 2>/dev/null); do
        $DOCKER rm -f "$c" >/dev/null 2>&1 || true
    done
    $DOCKER network rm "$NET" >/dev/null 2>&1 || true
    $DOCKER volume rm "$PFX-data" >/dev/null 2>&1 || true
    $DOCKER rmi "$PFX-tools:latest" "$PFX-base-deb12:latest" "$PFX-base-ubu2404:latest" \
        "$PFX-base-rocky9:latest" >/dev/null 2>&1 || true
    rm -rf "$WORK"
    if [ "$rc" -eq 0 ]; then say "all checks passed"; else say "stopped with status $rc; everything of this test is removed"; fi
    exit "$rc"
}
trap cleanup EXIT INT TERM HUP

command -v openssl >/dev/null 2>&1 || fail "openssl not found"
$DOCKER info >/dev/null 2>&1 || fail "Docker daemon not reachable (DOCKER=$DOCKER)"
# A leftover of an earlier run would be mixed in: start clean.
for c in $($DOCKER ps -aq --filter "name=^$PFX-" 2>/dev/null); do $DOCKER rm -f "$c" >/dev/null; done
$DOCKER network rm "$NET" >/dev/null 2>&1 || true
$DOCKER volume rm "$PFX-data" >/dev/null 2>&1 || true

rm -rf "$WORK"
mkdir -p "$WORK"
umask 077

# ---- 1. packages ----------------------------------------------------------------------------------
# build SOURCE-DIR OUT-DIR: both Linux architectures and the macOS binaries in the Go image, the same build.sh as the pipeline.
build() {
    mkdir -p "$2"
    $DOCKER run --rm --name "$PFX-build" --cpus 2 -e GOFLAGS=-p=2 -e CGO_ENABLED=0 \
        -v "$1":/work -v "$2":/out -w /work \
        -v swarmblock-gomod:/go/pkg/mod -v swarmblock-gocache:/root/.cache/go-build \
        "$GO_IMAGE" sh -c 'sh packaging/client/build.sh x86_64 /out && sh packaging/client/build.sh aarch64 /out && sh packaging/client/build.sh darwin /out' \
        >"$WORK/build-$(basename "$2").log" 2>&1 || { cat "$WORK/build-$(basename "$2").log" >&2; fail "build failed"; }
    [ "$(ls "$2" | wc -l | tr -d ' ')" -eq 10 ] || fail "build produced other than ten files (eight packages, two macOS binaries) in $2"
}

say "building $OLD (from the tree) and $NEW (test copy)"
build "$ROOT" "$WORK/pkg-$OLD"
mkdir -p "$WORK/src-$NEW"
for item in cmd internal go.mod go.sum LICENSE-APACHE LICENSE-MIT packaging; do
    cp -R "$ROOT/$item" "$WORK/src-$NEW/"
done
printf '%s\n' "$NEW" > "$WORK/src-$NEW/packaging/VERSION"
build "$WORK/src-$NEW" "$WORK/pkg-$NEW"

# ---- 2. TLS front, Forgejo, repository --------------------------------------------------------------
mkdir -p "$WORK/tls"
(
    cd "$WORK/tls"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 \
        -subj "/CN=swarmblock client repository test CA" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=git.ar21.de" 2>/dev/null
    printf 'subjectAltName=DNS:git.ar21.de\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > ext.cnf
    openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 2 -extfile ext.cnf 2>/dev/null
)
openssl verify -CAfile "$WORK/tls/ca.crt" "$WORK/tls/leaf.crt" >/dev/null || fail "test certificate does not verify"

$DOCKER network create --internal "$NET" >/dev/null
$DOCKER volume create "$PFX-data" >/dev/null
say "starting Forgejo ($FORGEJO_IMAGE, SQLite)"
$DOCKER run -d --name "$PFX-forgejo" --network "$NET" --cpus 1 -m 768m \
    -e USER_UID=1000 -e USER_GID=1000 \
    -e FORGEJO__security__INSTALL_LOCK=true \
    -e FORGEJO__database__DB_TYPE=sqlite3 \
    -e FORGEJO__server__DOMAIN=git.ar21.de \
    -e FORGEJO__server__ROOT_URL=https://git.ar21.de/ \
    -e FORGEJO__server__HTTP_PORT=3000 \
    -e FORGEJO__server__HTTP_ADDR=0.0.0.0 \
    -e FORGEJO__service__DISABLE_REGISTRATION=true \
    -e FORGEJO__packages__ENABLED=true \
    -e FORGEJO__actions__ENABLED=false \
    -e FORGEJO__security__SECRET_KEY=swb-client-repo-test-secret \
    -e FORGEJO__security__INTERNAL_TOKEN=swb-client-repo-test-internal-token \
    -v "$PFX-data":/data "$FORGEJO_IMAGE" >/dev/null
i=0
until $DOCKER exec "$PFX-forgejo" wget -qO- http://127.0.0.1:3000/api/v1/version >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 120 ] || fail "Forgejo did not start"
    sleep 1
done

FJ="$DOCKER exec -u git $PFX-forgejo forgejo --config /data/gitea/conf/app.ini admin user"
PW=$(openssl rand -hex 16)
$FJ create --username "$REGISTRY_OWNER" --password "$PW" --email "$REGISTRY_OWNER@client-repo-test.invalid" \
    --must-change-password=false --admin >/dev/null || fail "creating the test owner failed"
unset PW
PUB_TOKEN=$($FJ generate-access-token --username "$REGISTRY_OWNER" --token-name repo-test-publish \
    --scopes write:package,read:package,write:repository,read:repository --raw | tail -n 1)
SET_TOKEN=$($FJ generate-access-token --username "$REGISTRY_OWNER" --token-name repo-test-setup \
    --scopes write:user,write:repository,read:repository --raw | tail -n 1)
printf 'FORGEJO_TOKEN=%s\n' "$PUB_TOKEN" > "$WORK/publish.env"
printf 'FORGEJO_TOKEN=%s\n' "$SET_TOKEN" > "$WORK/setup.env"
unset PUB_TOKEN SET_TOKEN

# TLS front: answers for git.ar21.de inside the internal network and forwards to Forgejo.
$DOCKER create --name "$PFX-web" --network "$NET" --network-alias git.ar21.de --cpus 1 -m 128m "$NGINX_IMAGE" \
    sh -c 'mkdir -p /tls; while [ ! -f /tls/ready ]; do sleep 0.2; done; cat > /etc/nginx/conf.d/default.conf <<EOF
server {
  listen 443 ssl;
  server_name git.ar21.de;
  ssl_certificate /tls/leaf.crt;
  ssl_certificate_key /tls/leaf.key;
  client_max_body_size 200m;
  location / {
    proxy_pass http://'"$PFX-forgejo"':3000;
    proxy_set_header Host git.ar21.de;
    proxy_set_header X-Forwarded-Proto https;
    proxy_request_buffering off;
    proxy_buffering off;
  }
}
EOF
exec nginx -g "daemon off;"' >/dev/null
$DOCKER start "$PFX-web" >/dev/null
$DOCKER exec "$PFX-web" mkdir -p /tls
$DOCKER cp "$WORK/tls/leaf.crt" "$PFX-web:/tls/leaf.crt"
$DOCKER cp "$WORK/tls/leaf.key" "$PFX-web:/tls/leaf.key"
$DOCKER exec "$PFX-web" touch /tls/ready
WEB_IP=$($DOCKER inspect -f "{{ (index .NetworkSettings.Networks \"$NET\").IPAddress }}" "$PFX-web")
[ -n "$WEB_IP" ] || fail "TLS front has no address"
sleep 2

# Tools image: the pipeline's alpine with the test CA trusted (publish.sh and the API helper run in it).
mkdir -p "$WORK/tools"
cp "$WORK/tls/ca.crt" "$WORK/tools/swb-client-repo-test-ca.crt"
printf 'FROM %s\nRUN apk add --no-cache curl jq coreutils ca-certificates\nCOPY swb-client-repo-test-ca.crt /usr/local/share/ca-certificates/swb-client-repo-test-ca.crt\nRUN update-ca-certificates\n' \
    "$ALPINE_IMAGE" > "$WORK/tools/Dockerfile"
$DOCKER build -q -t "$PFX-tools:latest" "$WORK/tools" >/dev/null || fail "building the tools image failed"

api() {
    # api ENV-FILE METHOD PATH [JSON]: prints the HTTP status
    $DOCKER run --rm --name "$PFX-api" --network "$NET" --env-file "$1" -v "$TESTS/repo-api.sh":/api.sh:ro \
        "$PFX-tools:latest" sh /api.sh "$2" "$3" ${4:+"$4"}
}

say "creating repository $REGISTRY_OWNER/$REGISTRY_REPO with one commit"
status=$(api "$WORK/setup.env" POST /user/repos "{\"name\":\"$REGISTRY_REPO\",\"auto_init\":false,\"private\":false}")
[ "$status" = 201 ] || fail "creating the repository failed with HTTP $status"
readme=$(printf 'swarmblock test repository\n' | base64 | tr -d '\n')
status=$(api "$WORK/setup.env" POST "/repos/$REGISTRY_OWNER/$REGISTRY_REPO/contents/README.md" \
    "{\"content\":\"$readme\",\"message\":\"init\",\"branch\":\"main\"}")
[ "$status" = 201 ] || fail "creating the first commit failed with HTTP $status"

# publish TAG DIST-DIR: the pipeline's publish step, run with the test registry.
publish() {
    $DOCKER run --rm --name "$PFX-publish" --network "$NET" --env-file "$WORK/publish.env" \
        -e CI_FORGE_URL=https://git.ar21.de -e CI_REPO_OWNER="$REGISTRY_OWNER" -e CI_REPO_NAME="$REGISTRY_REPO" \
        -e CI_COMMIT_TAG="$1" \
        -v "$ROOT/packaging/client":/w/packaging/client:ro -v "$2":/w/dist/client-packages -w /w \
        "$PFX-tools:latest" sh packaging/client/publish.sh dist/client-packages >"$WORK/publish-$1.log" 2>&1 \
        || { sed 's/^/    /' "$WORK/publish-$1.log" >&2; fail "publish.sh failed for $1"; }
    sed 's/^/    /' "$WORK/publish-$1.log"
}

say "publishing $OLD with publish.sh"
publish "v$OLD" "$WORK/pkg-$OLD"

# ---- 3. guests ----------------------------------------------------------------------------------------
# guest_start NAME IMAGE FAMILY: systemd as PID 1, default bridge for the mirrors, git.ar21.de -> TLS front.
guest_start() {
    $DOCKER run -d --name "$1" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
        --tmpfs /run --tmpfs /run/lock --network "$NET" --add-host "git.ar21.de:$WEB_IP" \
        --cpus 1 -m 512m -v "$TESTS":/tests:ro "$2" >/dev/null
    $DOCKER network connect bridge "$1"
    $DOCKER exec "$1" systemctl is-system-running --wait >/dev/null 2>&1 || true
    if [ "$3" = deb ]; then
        $DOCKER cp "$WORK/tls/ca.crt" "$1:/usr/local/share/ca-certificates/swb-client-repo-test-ca.crt"
        $DOCKER exec "$1" update-ca-certificates >/dev/null
    else
        $DOCKER cp "$WORK/tls/ca.crt" "$1:/etc/pki/ca-trust/source/anchors/swb-client-repo-test-ca.crt"
        $DOCKER exec "$1" update-ca-trust
    fi
}

# guest_check NAME FAMILY PHASE [VERSION]: runs tests/guest.sh inside the guest; its output is shown.
guest_check() {
    if ! $DOCKER exec "$1" sh /tests/guest.sh "$2" "$3" ${4:-} >"$WORK/$1-$3.log" 2>&1; then
        sed 's/^/    /' "$WORK/$1-$3.log" >&2
        fail "$1: $3 failed"
    fi
    sed 's/^/    /' "$WORK/$1-$3.log"
}

# run_guide NAME: runs $WORK/NAME-guide.sh in the guest exactly as written; answers the prompts of apt and dnf with yes.
run_guide() {
    $DOCKER cp "$WORK/$1-guide.sh" "$1:/tmp/guide.sh"
    if ! yes | $DOCKER exec -i "$1" sh /tmp/guide.sh >"$WORK/$1-guide.log" 2>&1; then
        sed 's/^/    /' "$WORK/$1-guide.log" >&2
        fail "$1: the guide commands failed"
    fi
    if grep -q 'swarmblock-client: warning' "$WORK/$1-guide.log"; then
        sed 's/^/    /' "$WORK/$1-guide.log" >&2
        fail "$1: a maintainer script printed a warning"
    fi
    sed 's/^/    /' "$WORK/$1-guide.log"
}

# inline_run NAME COMMAND...: the test's own commands for upgrade and removal (the guide does not describe them).
inline_run() {
    name=$1
    shift
    printf '%s\n' "$@" > "$WORK/$name-guide.sh"
    run_guide "$name"
}

# guide_run NAME GUIDE-HEADING SED-FILTER: runs the sh block of one install section of the English client guide
# (docs/en/CLIENT.md) exactly as printed. A section ends at the next heading of level 2 or 3.
guide_run() {
    awk -v h="$2" '
        $0 ~ h { s = 1; next }
        s && /^##/ { exit }
        s && /^```sh$/ { b = 1; next }
        b && /^```$/ { b = 0; next }
        b { print }' "$ROOT/docs/en/CLIENT.md" > "$WORK/$1-guide.sh"
    [ -s "$WORK/$1-guide.sh" ] || fail "no shell block found in the guide for $1"
    if [ -n "$3" ]; then sed "$3" "$WORK/$1-guide.sh" > "$WORK/$1-guide.tmp" && mv "$WORK/$1-guide.tmp" "$WORK/$1-guide.sh"; fi
    run_guide "$1"
}

# same_commands ENGLISH-HEADING GERMAN-HEADING: the shell blocks of both client guides must be identical.
same_commands() {
    awk -v h="$1" '$0 ~ h { s = 1; next } s && /^##/ { exit } s && /^```sh$/ { b = 1; next } b && /^```$/ { b = 0; next } b { print }' \
        "$ROOT/docs/en/CLIENT.md" > "$WORK/en.sh"
    awk -v h="$2" '$0 ~ h { s = 1; next } s && /^##/ { exit } s && /^```sh$/ { b = 1; next } b && /^```$/ { b = 0; next } b { print }' \
        "$ROOT/docs/de/CLIENT.md" > "$WORK/de.sh"
    [ -s "$WORK/en.sh" ] || fail "no shell block in the English guide for $1"
    cmp -s "$WORK/en.sh" "$WORK/de.sh" || fail "English and German guide print different commands ($1 / $2)"
}
same_commands '^### Debian and Ubuntu [(]apt[)]' '^### Debian und Ubuntu [(]apt[)]'
same_commands '^### Rocky, Alma, RHEL 9 [(]dnf[)]' '^### Rocky, Alma, RHEL 9 [(]dnf[)]'
say "English and German guides print the same commands"

# Base images: a systemd PID 1 on each distribution; the Debian and Ubuntu images keep their package docs
# (the examples are read from /usr/share/doc, which the slim images exclude by default).
mkdir -p "$WORK/base-deb12" "$WORK/base-ubu2404" "$WORK/base-rocky9"
printf 'FROM debian:12-slim\nENV DEBIAN_FRONTEND=noninteractive\nRUN sed -i "/^path-exclude/d" /etc/dpkg/dpkg.cfg.d/* 2>/dev/null; apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus curl ca-certificates sudo procps iproute2 && apt-get clean && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' > "$WORK/base-deb12/Dockerfile"
printf 'FROM ubuntu:24.04\nENV DEBIAN_FRONTEND=noninteractive\nRUN sed -i "/^path-exclude/d" /etc/dpkg/dpkg.cfg.d/* 2>/dev/null; apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus curl ca-certificates sudo procps iproute2 && apt-get clean && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' > "$WORK/base-ubu2404/Dockerfile"
printf 'FROM rockylinux:9\nRUN dnf -y install systemd ca-certificates procps-ng iproute && dnf clean all\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' > "$WORK/base-rocky9/Dockerfile"
say "building the systemd base images"
$DOCKER build -q -t "$PFX-base-deb12:latest" "$WORK/base-deb12" >/dev/null || fail "building the Debian base image failed"
$DOCKER build -q -t "$PFX-base-ubu2404:latest" "$WORK/base-ubu2404" >/dev/null || fail "building the Ubuntu base image failed"
$DOCKER build -q -t "$PFX-base-rocky9:latest" "$WORK/base-rocky9" >/dev/null || fail "building the Rocky base image failed"

# Each phase runs for all guests in turn: f_NAME NAME FAMILY (deb or rpm).
for_each() {
    $1 "$PFX-deb12" deb
    $1 "$PFX-ubu2404" deb
    $1 "$PFX-rocky9" rpm
}

f_start() {
    case "$1" in
        "$PFX-deb12") base=$PFX-base-deb12:latest ;;
        "$PFX-ubu2404") base=$PFX-base-ubu2404:latest ;;
        *) base=$PFX-base-rocky9:latest ;;
    esac
    say "starting $1 ($base)"
    guest_start "$1" "$base" "$2"
}

f_tamper() {
    say "$1: changed index and package are refused"
    guest_check "$1" "$2" tamper "$OLD"
}

f_install() {
    say "$1: install $OLD with the commands of the guide"
    if [ "$2" = deb ]; then
        guide_run "$1" '^### Debian and Ubuntu [(]apt[)]' ''
    else
        guide_run "$1" '^### Rocky, Alma, RHEL 9 [(]dnf[)]' 's/sudo //g'
    fi
    say "$1: check the install"
    guest_check "$1" "$2" check-install "$OLD"
    guest_check "$1" "$2" ctl-install "$OLD"
}

f_configure() {
    say "$1: configuration from the examples, one service started"
    guest_check "$1" "$2" configure
}

f_upgrade() {
    say "$1: upgrade $OLD to $NEW with the commands of the guide"
    if [ "$2" = deb ]; then
        inline_run "$1" 'apt-get update' 'apt-get install swarmblock-client'
    else
        inline_run "$1" 'dnf upgrade --refresh swarmblock-client'
    fi
    guest_check "$1" "$2" upgrade "$NEW"
    guest_check "$1" "$2" ctl-upgrade "$NEW"
}

f_remove() {
    say "$1: remove with the commands of the guide"
    if [ "$2" = deb ]; then
        inline_run "$1" 'apt-get remove swarmblock-client'
    else
        inline_run "$1" 'dnf remove swarmblock-client'
    fi
    grep -q 'were KEPT' "$WORK/$1-guide.log" || fail "$1: the removal does not say which files were kept"
    guest_check "$1" "$2" remove
    guest_check "$1" "$2" ctl-remove "$NEW"
    if [ "$2" = deb ]; then
        say "$1: purge with the commands of the guide"
        inline_run "$1" 'apt-get purge swarmblock-client'
        grep -q 'were KEPT' "$WORK/$1-guide.log" || fail "$1: the purge does not say which files were kept"
        guest_check "$1" "$2" purge
    fi
}

for_each f_start
for_each f_tamper
for_each f_install
for_each f_configure
say "publishing $NEW (test only, local registry) with publish.sh"
publish "v$NEW" "$WORK/pkg-$NEW"
for_each f_upgrade
for_each f_remove
