#!/bin/sh
# Publishes the swarmblock-client and swarmblockctl packages of one release tag to Forgejo (eight packages):
#   1. the four .deb files to the Debian registry (distribution stable, component main),
#   2. the four .rpm files to the RPM registry (no group),
#   3. a Forgejo release for the tag with SHA256SUMS attached first, then the eight packages and the two macOS
#      binaries of swarmblockctl (swarmblockctl_<VERSION>_darwin_arm64 and _amd64, plain files, not in a registry).
#
# Every file that already exists is checked BEFORE anything is uploaded: the existing registry package
# or release asset is downloaded and its SHA-256 is compared with the local file. An identical file is
# skipped. If any existing file differs, the script stops with an error and uploads nothing, so the
# registry and the release never end up with files that differ from what was built for the tag.
#
# Usage: packaging/client/publish.sh <dist-dir>
#
# Required environment (Woodpecker built-in variables and one secret):
#   CI_FORGE_URL    forge base URL, e.g. https://forgejo.example.org (http:// only for 127.0.0.1 and localhost)
#   CI_REPO_OWNER   owner of the repository (also the registry owner)
#   CI_REPO_NAME    repository name
#   CI_COMMIT_TAG   release tag, e.g. v0.1.0 (RELEASE_TAG is accepted as an alternative)
#   FORGEJO_TOKEN   access token with package write and repository write permission (secret forgejo_token)
#
# Requires: curl, jq, coreutils (sha256sum).
#
# The token is never printed and never put on a command line: curl reads it from a config on stdin
# as an Authorization header. curl never follows redirects here (no -L), so the token is never sent to
# a redirect target. Download URLs taken from the forge API are used only if they start with CI_FORGE_URL.
set -eu

fail() {
    echo "publish-client-packages: error: $*" >&2
    exit 1
}

[ $# -eq 1 ] || fail "usage: publish.sh <dist-dir>"
DIST=$1
[ -d "$DIST" ] || fail "dist directory not found: $DIST"

for var in CI_FORGE_URL CI_REPO_OWNER CI_REPO_NAME FORGEJO_TOKEN; do
    eval "value=\${$var:-}"
    [ -n "$value" ] || fail "$var is not set"
done

TAG=${RELEASE_TAG:-${CI_COMMIT_TAG:-}}
case "$TAG" in
    v*) ;;
    *) fail "the release tag must start with 'v' (got: '${TAG:-<empty>}'); publishing is for tags only" ;;
esac
# The tag becomes part of file names and request paths, so it is checked strictly before any use: only
# v<MAJOR>.<MINOR>.<PATCH>, digits and dots (no whitespace, newline, quote, slash or shell characters).
# Pre-releases are refused: build.sh cannot name them (no conversion to RPM version syntax), and build.sh
# requires the tag to equal packaging/VERSION.
case "$TAG" in
    ''|*[!0-9A-Za-z.v]*) fail "the release tag must be v<MAJOR>.<MINOR>.<PATCH> (only digits and dots after the v; the tag contains other characters)" ;;
esac
if ! printf '%s\n' "$TAG" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    fail "the release tag must be v<MAJOR>.<MINOR>.<PATCH> without pre-release part (got: $TAG)"
fi
VERSION=${TAG#v}

case "$FORGEJO_TOKEN" in
    *[\"\\]*) fail "FORGEJO_TOKEN contains a quote or backslash; refusing to build the curl header" ;;
esac
# A control character (newline, carriage return, tab, ...) would break the curl config line or the header.
# $(...) strips trailing newlines, so the comparison uses tr output directly.
token_clean=$(printf '%s' "$FORGEJO_TOKEN" | tr -d '[:cntrl:]')
if [ "$token_clean" != "$FORGEJO_TOKEN" ]; then
    fail "FORGEJO_TOKEN contains a control character (newline, carriage return, tab or similar); refusing to build the curl header"
fi

FORGE=${CI_FORGE_URL%/}
case "$FORGE" in
    *@*) fail "CI_FORGE_URL must not contain user information" ;;
esac
# The token goes to this host: plain HTTP is allowed only for the local test mock.
case "$FORGE" in
    https://?*) ;;
    http://127.0.0.1|http://127.0.0.1:*|http://localhost|http://localhost:*) ;;
    http://*)
        fail "CI_FORGE_URL uses plain http://, which would send the token unencrypted; use https:// (http:// is allowed only for 127.0.0.1 and localhost)"
        ;;
    *) fail "CI_FORGE_URL must start with https:// (got: $FORGE)" ;;
esac

OWNER=$CI_REPO_OWNER
REPO=$CI_REPO_NAME
# Owner and repository become part of request paths: accept only the characters Forgejo allows.
for name_value in "owner:$OWNER" "repository:$REPO"; do
    case "${name_value#*:}" in
        ''|*[!A-Za-z0-9._-]*|.|..) fail "invalid ${name_value%%:*} name: '${name_value#*:}'" ;;
    esac
done

API="$FORGE/api/v1/repos/$OWNER/$REPO"
RPM_VERSION="${VERSION}-1"
DEB_POOL="$FORGE/api/packages/$OWNER/debian/pool/stable/main"
RPM_REPO="$FORGE/api/packages/$OWNER/rpm"
PACKAGES="swarmblock-client swarmblockctl"

# package_names PKG: sets the four file names of PKG (.deb and .rpm, amd64/arm64, x86_64/aarch64).
package_names() {
    DEB_AMD64="${1}_${RPM_VERSION}_amd64.deb"
    DEB_ARM64="${1}_${RPM_VERSION}_arm64.deb"
    RPM_X86_64="${1}-${RPM_VERSION}.x86_64.rpm"
    RPM_AARCH64="${1}-${RPM_VERSION}.aarch64.rpm"
}

FILES=""
for PKG_NAME in $PACKAGES; do
    package_names "$PKG_NAME"
    FILES="$FILES $DEB_AMD64 $DEB_ARM64 $RPM_X86_64 $RPM_AARCH64"
done

MAC_FILES="swarmblockctl_${VERSION}_darwin_arm64 swarmblockctl_${VERSION}_darwin_amd64"

for name in $FILES $MAC_FILES; do
    [ -s "$DIST/$name" ] || fail "missing package: $DIST/$name"
done

# SHA256SUMS is generated here from exactly the eight packages and the two macOS binaries, then verified.
(
    cd "$DIST"
    # shellcheck disable=SC2086 # FILES and MAC_FILES are lists of file names without spaces
    sha256sum $FILES $MAC_FILES > SHA256SUMS
    sha256sum -c SHA256SUMS
)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
RESP=$WORK/resp            # body of the last API call
JSON=$WORK/json            # release creation payload
DL=$WORK/download          # body of the last download of an existing file
PLAN=$WORK/plan            # registry uploads still to do: "<deb|rpm> <file>"
ATTACH=$WORK/attach        # release assets still to attach: "<file>"
ASSETS=$WORK/assets        # assets on the existing release: "<name> <browser_download_url>"
PROBLEMS=$WORK/problems    # differences found; any line here stops the script before an upload
: > "$PLAN"
: > "$ATTACH"
: > "$ASSETS"
: > "$PROBLEMS"

# api METHOD URL [curl options...]: prints the HTTP status, the body goes to $RESP.
# The token is supplied through curl's config on stdin, never as an argument.
api() {
    method=$1
    url=$2
    shift 2
    printf 'header = "Authorization: token %s"\n' "$FORGEJO_TOKEN" \
        | curl -sS -K - -X "$method" -o "$RESP" -w '%{http_code}' "$@" "$url"
}

# fetch URL OUTFILE: GET with the token; prints the HTTP status, the body goes to OUTFILE.
# No -L: a redirect is reported as an error and is not followed.
fetch() {
    printf 'header = "Authorization: token %s"\n' "$FORGEJO_TOKEN" \
        | curl -sS -K - -o "$2" -w '%{http_code}' "$1"
}

# snippet FILE: first bytes of a response body, for error messages.
snippet() {
    head -c 300 "$1" | tr -d '\r' | tr '\n' ' '
}

sha256_of() {
    sha256sum "$1" | cut -d' ' -f1
}

problem() {
    printf '%s\n' "$*" >> "$PROBLEMS"
}

# check_registry KIND LABEL FILE URL: an existing package must be identical; a missing one is queued.
check_registry() {
    kind=$1
    label=$2
    name=$3
    url=$4
    status=$(fetch "$url" "$DL") || fail "could not query $name in $label: curl failed"
    case "$status" in
        200)
            local_sum=$(sha256_of "$DIST/$name")
            registry_sum=$(sha256_of "$DL")
            if [ "$registry_sum" = "$local_sum" ]; then
                echo "already in $label, skipped (identical SHA-256): $name"
            else
                problem "$name is already in $label with a different SHA-256 (registry: $registry_sum, local build: $local_sum)"
            fi
            ;;
        404)
            echo "$kind $name" >> "$PLAN"
            ;;
        *)
            fail "checking $name in $label failed with HTTP $status: $(snippet "$DL")"
            ;;
    esac
}

for PKG_NAME in $PACKAGES; do
    package_names "$PKG_NAME"
    check_registry deb "Debian registry" "$DEB_AMD64" "$DEB_POOL/$DEB_AMD64"
    check_registry deb "Debian registry" "$DEB_ARM64" "$DEB_POOL/$DEB_ARM64"
    check_registry rpm "RPM registry" "$RPM_X86_64" "$RPM_REPO/package/$PKG_NAME/$RPM_VERSION/x86_64"
    check_registry rpm "RPM registry" "$RPM_AARCH64" "$RPM_REPO/package/$PKG_NAME/$RPM_VERSION/aarch64"
done

# Release: reuse an existing release for the tag, otherwise it is created after the uploads.
RELEASE_ID=""
status=$(api GET "$API/releases/tags/$TAG") || fail "could not query release $TAG: curl failed"
case "$status" in
    200)
        RELEASE_ID=$(jq -r '.id' "$RESP")
        case "$RELEASE_ID" in
            ''|*[!0-9]*) fail "could not read the release id for $TAG" ;;
        esac
        echo "release $TAG already exists (id $RELEASE_ID), reusing it"
        ;;
    404) ;;
    *) fail "querying release $TAG failed with HTTP $status: $(snippet "$RESP")" ;;
esac

# Existing assets of the release: each one must be identical; a missing one is queued for attaching.
if [ -n "$RELEASE_ID" ]; then
    status=$(api GET "$API/releases/$RELEASE_ID/assets") || fail "could not list the assets: curl failed"
    [ "$status" = 200 ] || fail "listing the assets failed with HTTP $status: $(snippet "$RESP")"
    jq -r '.[] | "\(.name) \(.browser_download_url // "")"' "$RESP" > "$ASSETS"
fi

check_asset() {
    name=$1
    url=$(awk -v n="$name" '$1 == n { print $2; exit }' "$ASSETS")
    if [ -z "$url" ]; then
        echo "$name" >> "$ATTACH"
        return 0
    fi
    case "$url" in
        "$FORGE/"*) ;;
        *)
            problem "release asset $name has the download URL $url, which is not on the forge host $FORGE; the token is not sent there"
            return 0
            ;;
    esac
    status=$(fetch "$url" "$DL") || fail "could not download the existing asset $name: curl failed"
    [ "$status" = 200 ] || fail "downloading the existing asset $name failed with HTTP $status: $(snippet "$DL")"
    local_sum=$(sha256_of "$DIST/$name")
    asset_sum=$(sha256_of "$DL")
    if [ "$asset_sum" = "$local_sum" ]; then
        echo "asset already attached, skipped (identical SHA-256): $name"
    else
        problem "release asset $name differs (release: $asset_sum, local build: $local_sum)"
    fi
}

# SHA256SUMS is checked and attached first: a run that stops half-way must not leave the public release without its checksums.
for name in SHA256SUMS $FILES $MAC_FILES; do
    check_asset "$name"
done

if [ -s "$PROBLEMS" ]; then
    while IFS= read -r line; do
        echo "publish-client-packages: error: $line" >&2
    done < "$PROBLEMS"
    cat >&2 <<EOF
publish-client-packages: error: nothing was uploaded or attached for $TAG.
  The registry or the release already holds files that differ from this build (builds are not
  bit-identical). To publish this build, delete the differing package version in the registry and the
  differing release assets in Forgejo, then re-run. Or release a new version with a new tag.
EOF
    exit 1
fi

# upload LABEL FILE URL: registry upload. Only files that were missing during the check reach this point.
upload() {
    label=$1
    file=$2
    url=$3
    status=$(api PUT "$url" --upload-file "$DIST/$file") || fail "upload of $file to $label: curl failed"
    case "$status" in
        200|201|204)
            echo "published to $label: $file"
            ;;
        409)
            fail "$file appeared in $label during this run (HTTP 409); it was not compared, so publishing stops here. Check the registry before re-running."
            ;;
        *)
            fail "upload of $file to $label failed with HTTP $status: $(snippet "$RESP")"
            ;;
    esac
}

while read -r kind file; do
    case "$kind" in
        deb) upload "Debian registry" "$file" "$DEB_POOL/upload" ;;
        rpm) upload "RPM registry" "$file" "$RPM_REPO/upload" ;;
        *) fail "internal error: unknown upload kind '$kind'" ;;
    esac
done < "$PLAN"

if [ -z "$RELEASE_ID" ]; then
    printf '{"tag_name":"%s","name":"%s","draft":false,"prerelease":false}' "$TAG" "$TAG" > "$JSON"
    status=$(api POST "$API/releases" -H 'Content-Type: application/json' --data-binary "@$JSON") \
        || fail "could not create release $TAG: curl failed"
    [ "$status" = 201 ] || fail "creating release $TAG failed with HTTP $status: $(snippet "$RESP")"
    RELEASE_ID=$(jq -r '.id' "$RESP")
    case "$RELEASE_ID" in
        ''|*[!0-9]*) fail "could not read the release id for $TAG" ;;
    esac
    echo "created release $TAG (id $RELEASE_ID)"
fi

while read -r name; do
    status=$(api POST "$API/releases/$RELEASE_ID/assets?name=$name" -F "attachment=@$DIST/$name") \
        || fail "attaching $name: curl failed"
    case "$status" in
        201) echo "attached to release $TAG: $name" ;;
        *) fail "attaching $name failed with HTTP $status: $(snippet "$RESP")" ;;
    esac
done < "$ATTACH"

echo "publish-client-packages: done for $TAG"
