#!/bin/sh
# Test helper for repo-test.sh: one Forgejo API call. Runs in the publish container, which trusts the test CA.
# The token comes from FORGEJO_TOKEN (environment), never from the command line.
#
# Usage: repo-api.sh METHOD PATH [JSON]    prints the HTTP status code only
set -eu

method=$1
path=$2
data=${3:-}

set -- -sS -K - -X "$method" -o /tmp/repo-api-body -w '%{http_code}' -H 'Content-Type: application/json'
if [ -n "$data" ]; then
    set -- "$@" --data-binary "$data"
fi
printf 'header = "Authorization: token %s"\n' "$FORGEJO_TOKEN" | curl "$@" "https://git.ar21.de/api/v1$path"
echo
