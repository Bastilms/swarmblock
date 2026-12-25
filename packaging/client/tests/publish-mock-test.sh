#!/bin/sh
# Tests publish.sh against tests/mock_forgejo.py (a local mock; it never contacts a real server).
# Run inside an Alpine container with this folder mounted at /tests and packaging/client at /client:
#   docker run --rm -v <repo>/packaging/client:/client:ro alpine:latest sh /client/tests/publish-mock-test.sh
#
# Checks: clean publish of the eight packages and the two macOS binaries, SHA256SUMS attached first; re-run for the same tag with identical files (skipped, no duplicates); re-run
# with a registry package that differs and with a release asset that differs (both stop before any
# upload); HTTP 4xx/5xx failures; plain http:// to a non-local host refused; a release asset URL on
# another host refused; redirects never followed (no token sent to a redirect target); token only in the
# Authorization header, never printed; refusal of a missing or mismatching tag; strict tags (shell characters,
# path traversal, quotes, whitespace, newlines, pre-releases) and tokens with control characters refused
# before any request.
set -eu

HERE=/client
PORT=8765
FORGE_LOCAL="http://127.0.0.1:$PORT"
TOKEN=swb-test-token-0123456789
WORK=$(mktemp -d)
DIST=$WORK/dist
REBUILT=$WORK/rebuilt
LOG=$WORK/mock.log
MOCK_PID=""
RUN=0
FAILS=0

apk add --no-cache -q curl coreutils jq python3 >/dev/null

DEB=swarmblock-client_0.1.0-1_amd64.deb
mkdir -p "$DIST"
for pkg in swarmblock-client swarmblockctl; do
    for f in ${pkg}_0.1.0-1_amd64.deb ${pkg}_0.1.0-1_arm64.deb \
             ${pkg}-0.1.0-1.x86_64.rpm ${pkg}-0.1.0-1.aarch64.rpm; do
        printf 'fake package content for %s\n' "$f" > "$DIST/$f"
    done
done
for f in swarmblockctl_0.1.0_darwin_arm64 swarmblockctl_0.1.0_darwin_amd64; do
    printf 'fake macOS binary %s\n' "$f" > "$DIST/$f"
done
# A rebuild of the same version: same file name, different bytes (builds are not bit-identical).
mkdir -p "$REBUILT"
cp "$DIST"/* "$REBUILT"/
printf 'fake package content for %s\nrebuilt\n' "$DEB" > "$REBUILT/$DEB"

pass() { echo "publish-mock-test: ok: $*"; }
failt() { echo "publish-mock-test: FAIL: $*" >&2; FAILS=$((FAILS + 1)); }

stop_mock() {
    if [ -n "$MOCK_PID" ]; then
        kill "$MOCK_PID" 2>/dev/null || true
        wait "$MOCK_PID" 2>/dev/null || true
        MOCK_PID=""
    fi
}

# start_mock [VAR=value ...]: fresh mock state with the given injected failures or seeds.
start_mock() {
    stop_mock
    : > "$LOG"
    env "$@" MOCK_TOKEN="$TOKEN" python3 "$HERE/tests/mock_forgejo.py" "$PORT" "$LOG" &
    MOCK_PID=$!
    i=0
    until curl -s -o /dev/null "$FORGE_LOCAL/__health"; do
        i=$((i + 1))
        [ "$i" -lt 100 ] || { echo "mock did not start" >&2; exit 1; }
        sleep 0.1
    done
}

# run_publish [TAG-or-empty] [TOKEN] [FORGE-URL] [DIST-DIR]: runs publish.sh; sets RC and OUT.
run_publish() {
    RUN=$((RUN + 1))
    OUT="$WORK/out$RUN.txt"
    RC=0
    env CI_FORGE_URL="${3-$FORGE_LOCAL}" CI_REPO_OWNER=testowner CI_REPO_NAME=testrepo \
        CI_COMMIT_TAG="${1-v0.1.0}" FORGEJO_TOKEN="${2-$TOKEN}" \
        sh "$HERE/publish.sh" "${4-$DIST}" > "$OUT" 2>&1 || RC=$?
}

expect_grep() {
    # expect_grep COUNT PATTERN FILE DESCRIPTION
    n=$(grep -c -- "$2" "$3" || true)
    if [ "$n" -eq "$1" ]; then pass "$4 ($n)"; else failt "$4: expected $1, got $n"; fi
}

# writes: number of registry uploads and asset uploads/release creations the mock has seen so far.
writes() {
    grep -cE '^(PUT|POST) ' "$LOG" || true
}

# 1. Clean publish.
start_mock
run_publish
if [ "$RC" -eq 0 ]; then pass "clean publish exits 0"; else failt "clean publish exit $RC: $(cat "$OUT")"; fi
expect_grep 4 "published to Debian registry" "$OUT" "four debs published (client and swarmblockctl)"
expect_grep 4 "published to RPM registry" "$OUT" "four rpms published (client and swarmblockctl)"
expect_grep 1 "created release v0.1.0" "$OUT" "release created"
expect_grep 11 "attached to release v0.1.0" "$OUT" "eight packages, two macOS binaries and SHA256SUMS attached"
expect_grep 8 "^PUT " "$LOG" "eight registry uploads reached the server"
expect_grep 11 "^POST /api/v1/repos/testowner/testrepo/releases/7/assets" "$LOG" "eleven asset uploads reached the server"
first_asset=$(grep '^attached to release' "$OUT" | head -n 1)
case "$first_asset" in
    *": SHA256SUMS") pass "SHA256SUMS is the first asset attached" ;;
    *) failt "SHA256SUMS is not the first asset attached (first: $first_asset)" ;;
esac

# 2. Re-run for the same tag, identical files: everything is compared and skipped, nothing is duplicated.
run_publish
if [ "$RC" -eq 0 ]; then pass "re-run with identical files exits 0"; else failt "re-run exit $RC: $(cat "$OUT")"; fi
expect_grep 4 "already in Debian registry, skipped" "$OUT" "re-run: debs skipped (identical SHA-256)"
expect_grep 4 "already in RPM registry, skipped" "$OUT" "re-run: rpms skipped (identical SHA-256)"
expect_grep 1 "already exists (id 7), reusing it" "$OUT" "re-run: release reused"
expect_grep 11 "asset already attached, skipped" "$OUT" "re-run: eleven assets skipped (identical SHA-256)"
expect_grep 8 "^PUT " "$LOG" "re-run: no registry re-upload"
expect_grep 11 "^POST /api/v1/repos/testowner/testrepo/releases/7/assets" "$LOG" "re-run: no duplicate asset uploads"
expect_grep 1 "^POST /api/v1/repos/testowner/testrepo/releases " "$LOG" "re-run: no second release created"

# 3. Token: sent only as the Authorization header, never in a URL, never printed.
if grep -q 'auth_ok=False' "$LOG"; then failt "some request was not authorized: $(grep auth_ok=False "$LOG" | head -1)"; else pass "every request carried the token header"; fi
if grep -q 'token_in_url=True' "$LOG"; then failt "token appeared in a URL"; else pass "token never in a URL"; fi
if grep -rq -- "$TOKEN" "$WORK"/out*.txt; then failt "token printed by publish.sh"; else pass "token not printed"; fi

# 4. Registry package differs from the local build: stop before any upload.
start_mock
run_publish
before=$(writes)
run_publish v0.1.0 "$TOKEN" "$FORGE_LOCAL" "$REBUILT"
if [ "$RC" -ne 0 ] && grep -q "$DEB is already in Debian registry with a different SHA-256" "$OUT"; then
    pass "differing registry package stops the script and names the file"
else
    failt "differing registry package not reported (rc=$RC): $(cat "$OUT")"
fi
if [ "$(writes)" -eq "$before" ]; then pass "differing registry package: nothing uploaded or attached"; else failt "differing registry package: writes went from $before to $(writes)"; fi
if grep -q "nothing was uploaded" "$OUT"; then pass "differing registry package: error says nothing was uploaded"; else failt "no 'nothing was uploaded' message"; fi

# 5. Release asset differs from the local build (registry empty): stop before any upload.
start_mock "MOCK_SEED_ASSET=$DEB=$REBUILT/$DEB"
run_publish
if [ "$RC" -ne 0 ] && grep -q "release asset $DEB differs" "$OUT"; then
    pass "differing release asset stops the script and names the file"
else
    failt "differing release asset not reported (rc=$RC): $(cat "$OUT")"
fi
if [ "$(writes)" -eq 0 ]; then pass "differing release asset: nothing uploaded or attached"; else failt "differing release asset: $(writes) write(s) happened"; fi

# 6. HTTP failures stop the script with the status code.
start_mock MOCK_FAIL_DEB=500
run_publish
if [ "$RC" -ne 0 ] && grep -q 'HTTP 500' "$OUT"; then pass "Debian upload 500 fails clearly"; else failt "Debian 500 not reported (rc=$RC): $(cat "$OUT")"; fi

start_mock MOCK_FAIL_RPM=403
run_publish
if [ "$RC" -ne 0 ] && grep -q 'HTTP 403' "$OUT"; then pass "RPM upload 403 fails clearly"; else failt "RPM 403 not reported (rc=$RC): $(cat "$OUT")"; fi

start_mock MOCK_FAIL_RELEASE=500
run_publish
if [ "$RC" -ne 0 ] && grep -q 'creating release v0.1.0 failed with HTTP 500' "$OUT"; then
    pass "release creation 500 fails clearly"
else
    failt "release 500 not reported (rc=$RC): $(cat "$OUT")"
fi

start_mock
run_publish v0.1.0 wrong-token-value
if [ "$RC" -ne 0 ] && grep -q 'HTTP 401' "$OUT"; then pass "wrong token gets 401 and fails"; else failt "401 not reported (rc=$RC)"; fi

# 7. Plain http:// to a non-local host is refused before any request.
start_mock
run_publish v0.1.0 "$TOKEN" "http://forge.example.org"
if [ "$RC" -ne 0 ] && grep -q 'plain http://' "$OUT" && [ ! -s "$LOG" ]; then
    pass "http:// to a non-local host refused before any request"
else
    failt "http:// to a non-local host not refused (rc=$RC)"
fi

# 8. A release asset whose download URL is on another host is refused; the token is not sent there.
start_mock "MOCK_SEED_ASSET=$DEB=$DIST/$DEB" "MOCK_ASSET_BASE=http://other.example.net:9"
run_publish
if [ "$RC" -ne 0 ] && grep -q 'not on the forge host' "$OUT" && ! grep -q '/download/' "$LOG"; then
    pass "asset URL on another host refused, not contacted"
else
    failt "asset URL on another host not refused (rc=$RC): $(cat "$OUT")"
fi

# 9. Redirects are never followed, so the token never reaches a redirect target.
start_mock MOCK_REDIRECT_REGISTRY=1
run_publish
if [ "$RC" -ne 0 ] && grep -q 'HTTP 302' "$OUT" && ! grep -q '/redirected' "$LOG"; then
    pass "registry redirect reported, not followed"
else
    failt "registry redirect not handled (rc=$RC): $(cat "$OUT")"
fi

start_mock "MOCK_SEED_ASSET=$DEB=$DIST/$DEB" MOCK_REDIRECT_ASSETS=1
run_publish
if [ "$RC" -ne 0 ] && grep -q 'HTTP 302' "$OUT" && ! grep -q '/redirected' "$LOG" && [ "$(writes)" -eq 0 ]; then
    pass "asset redirect reported, not followed, nothing uploaded"
else
    failt "asset redirect not handled (rc=$RC): $(cat "$OUT")"
fi

# 10. Refusals before any upload.
# A missing swarmblockctl package stops the publish before any request (the client packages are present).
MISSING=$WORK/missing-ctl
mkdir -p "$MISSING"
cp "$DIST"/swarmblock-client_* "$DIST"/swarmblock-client-* "$MISSING"/
start_mock
run_publish v0.1.0 "$TOKEN" "$FORGE_LOCAL" "$MISSING"
if [ "$RC" -ne 0 ] && grep -q 'missing package: .*swarmblockctl' "$OUT" && [ ! -s "$LOG" ]; then
    pass "missing swarmblockctl package refused before any request"
else
    failt "missing swarmblockctl package not refused (rc=$RC): $(cat "$OUT")"
fi
# A missing macOS binary stops the publish before any request, too.
MISSING_MAC=$WORK/missing-mac
mkdir -p "$MISSING_MAC"
cp "$DIST"/*.deb "$DIST"/*.rpm "$DIST"/swarmblockctl_0.1.0_darwin_arm64 "$MISSING_MAC"/
start_mock
run_publish v0.1.0 "$TOKEN" "$FORGE_LOCAL" "$MISSING_MAC"
if [ "$RC" -ne 0 ] && grep -q 'missing package: .*darwin_amd64' "$OUT" && [ ! -s "$LOG" ]; then
    pass "missing macOS binary refused before any request"
else
    failt "missing macOS binary not refused (rc=$RC): $(cat "$OUT")"
fi
start_mock
run_publish v0.2.0
if [ "$RC" -ne 0 ] && grep -q 'missing package' "$OUT" && [ ! -s "$LOG" ]; then
    pass "tag v0.2.0 without matching packages refused before any request"
else
    failt "tag mismatch not refused cleanly (rc=$RC)"
fi
run_publish ""
if [ "$RC" -ne 0 ] && grep -q "must start with 'v'" "$OUT"; then pass "empty tag refused"; else failt "empty tag not refused (rc=$RC)"; fi

# 11. Tags are strict: only v<MAJOR>.<MINOR>.<PATCH>. Bad tags (shell characters, path traversal, quotes,
#     whitespace, newlines, pre-releases, malformed versions) are refused before any request.
NLTAG=$(printf 'v1.2.3\nx')
TABTAG=$(printf 'v1.2.3\tx')
CRTAG=$(printf 'v1.2.3\r')
# shellcheck disable=SC2016 # the single-quoted tags are literal test input, not expanded on purpose
for bad in 'v1.2.3; rm' 'v1.2.3/../x' 'v1.2.3"' 'v1.2.3 ' 'v 1.2.3' "$NLTAG" "$TABTAG" "$CRTAG" \
           'v1.2.3$(id)' 'v1.2.3`id`' 'v1.2.3-rc.1' 'v1.2' 'v01.2.3' 'v1.2.3.4' '1.2.3'; do
    start_mock
    run_publish "$bad"
    if [ "$RC" -ne 0 ] && [ ! -s "$LOG" ]; then
        pass "bad tag refused before any request (case $((RUN)))"
    else
        failt "bad tag accepted or a request was made (rc=$RC, case $((RUN)))"
    fi
done
# A plain version passes the tag check (it then fails only because the packages for v1.2.3 are missing).
start_mock
run_publish v1.2.3
if [ "$RC" -ne 0 ] && grep -q 'missing package' "$OUT" && [ ! -s "$LOG" ]; then
    pass "plain version v1.2.3 accepted by the tag check"
else
    failt "plain version v1.2.3 not accepted (rc=$RC): $(cat "$OUT")"
fi

# 12. Tokens with control characters are refused before any request.
for badtok in "$(printf 'swb\ntoken')" "$(printf 'swb\rtoken')" "$(printf 'swb\ttoken')" \
              "$(printf 'swb-token\r')" "$(printf 'swb\033token')"; do
    start_mock
    run_publish v0.1.0 "$badtok"
    if [ "$RC" -ne 0 ] && grep -q 'control character' "$OUT" && [ ! -s "$LOG" ]; then
        pass "token with a control character refused before any request (case $((RUN)))"
    else
        failt "token with a control character not refused (rc=$RC, case $((RUN)))"
    fi
done

stop_mock
rm -rf "$WORK"
if [ "$FAILS" -eq 0 ]; then
    echo "publish-mock-test: all checks passed"
else
    echo "publish-mock-test: $FAILS check(s) failed" >&2
    exit 1
fi
