#!/bin/sh
# Prepares the Docker master in the current directory: ./config (master.toml, admin certificate and key) and
# ./secrets (keystore passphrase). See docs/en/MASTER-DOCKER.md.
# Usage: sh setup.sh <host-name>        for example: sh setup.sh master.example.org
# Existing files are kept, never overwritten. No secret is printed.
# New files are written to temporary files in the same directory and moved into place only after success.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
OWNER=65532                       # UID of the master image (distroless nonroot)

die() { echo "setup.sh: $*" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: sh setup.sh <host-name>"
HOST=$1
case $HOST in
    ''|-*|.*|*.|*..*|*[!A-Za-z0-9.-]*) die "host name may contain only letters, digits, '.' and '-' (example: master.example.org)" ;;
esac
[ -f "$HERE/master.toml" ] || die "template $HERE/master.toml not found"

# Temporary files of this run. The trap removes exactly these, and nothing else.
TMP_PASS= TMP_TOML= TMP_KEY= TMP_CRT=
cleanup() {
    for t in "$TMP_PASS" "$TMP_TOML" "$TMP_KEY" "$TMP_CRT"; do
        [ -n "$t" ] && rm -f -- "$t"
    done
    return 0
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# owner_master PATH...: gives the secret files to the container user. Files that already belong to OWNER are
# skipped. Done only when this script runs as root; otherwise the one command to run is printed.
# The script never calls sudo.
owner_master() {
    pending=""
    for f in "$@"; do
        [ "$(ls -ln "$f" | awk '{print $3}')" = "$OWNER" ] && continue
        if [ "$(id -u)" -eq 0 ]; then
            chown "$OWNER:$OWNER" "$f"
        else
            pending="$pending $f"
        fi
    done
    if [ -n "$pending" ]; then
        echo "warning: owner not changed. Run once as root: chown $OWNER:$OWNER$pending"
    fi
}

umask 077

# Symbolic links are refused: a link could move the secret to another place.
for p in config secrets config/master.toml config/admin.crt config/admin.key secrets/keystore_passphrase; do
    [ -L "$p" ] && die "$p is a symbolic link; refusing to write through it"
done
mkdir -p config secrets
chmod 0755 secrets config

# Modes are set only on files this run creates. A later run as the normal user must not touch files that
# already belong to OWNER.
if [ -e secrets/keystore_passphrase ]; then
    echo "kept:    secrets/keystore_passphrase"
else
    TMP_PASS=$(mktemp secrets/.keystore.XXXXXX)
    openssl rand -base64 32 > "$TMP_PASS" || die "openssl could not create the passphrase"
    chmod 0600 "$TMP_PASS"
    mv -f "$TMP_PASS" secrets/keystore_passphrase
    TMP_PASS=
    echo "created: secrets/keystore_passphrase"
fi

if [ -e config/master.toml ]; then
    echo "kept:    config/master.toml"
else
    TMP_TOML=$(mktemp config/.master.XXXXXX)
    sed "s/@HOST@/$HOST/g" "$HERE/master.toml" > "$TMP_TOML" || die "could not write master.toml"
    chmod 0644 "$TMP_TOML"
    mv -f "$TMP_TOML" config/master.toml
    TMP_TOML=
    echo "created: config/master.toml"
fi

if [ -e config/admin.crt ] || [ -e config/admin.key ]; then
    echo "kept:    config/admin.crt and config/admin.key"
else
    TMP_KEY=$(mktemp config/.admin-key.XXXXXX)
    TMP_CRT=$(mktemp config/.admin-crt.XXXXXX)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
        -keyout "$TMP_KEY" -out "$TMP_CRT" \
        -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST,DNS:localhost" >/dev/null 2>&1 \
        || die "openssl could not create the certificate"
    chmod 0600 "$TMP_KEY"
    chmod 0644 "$TMP_CRT"
    mv -f "$TMP_CRT" config/admin.crt
    TMP_CRT=
    mv -f "$TMP_KEY" config/admin.key
    TMP_KEY=
    echo "created: config/admin.crt and config/admin.key (self-signed, valid 365 days)"
fi

owner_master secrets/keystore_passphrase config/admin.key

echo
echo "Done. Next, in this directory:"
echo "  docker compose run --rm master init --config /etc/swarmblock/master.toml"
echo "  docker compose up -d master"
