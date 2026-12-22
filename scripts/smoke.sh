#!/bin/sh
# Builds the master and client binaries in a Go container and runs them as separate processes in an Alpine
# container with NET_ADMIN (nftables). Usage: scripts/smoke.sh   (needs docker; nothing is installed on the host)
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/swarmblock-smoke.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

echo "SMOKE: build binaries"
docker run --rm --name swb-smoke-build -v "$REPO":/work -v swarmblock-gomod:/go/pkg/mod \
	-v swarmblock-gocache:/root/.cache/go-build -v "$WORK":/out -e CGO_ENABLED=0 -w /work golang:1 \
	sh -c 'go build -o /out/swarmblock-master ./cmd/swarmblock-master && go build -o /out/swarmblock-client ./cmd/swarmblock-client' \
	|| { echo "SMOKE FAIL: build (see output above)" >&2; exit 1; }

echo "SMOKE: run in alpine with NET_ADMIN"
docker run --rm --name swb-smoke --cap-add NET_ADMIN -v "$WORK":/opt/bin:ro -v "$REPO/scripts":/opt/scripts:ro \
	alpine:latest sh -c 'apk add --no-cache nftables curl netcat-openbsd >/dev/null && sh /opt/scripts/smoke-inside.sh /opt/bin'
echo "SMOKE: PASS"
