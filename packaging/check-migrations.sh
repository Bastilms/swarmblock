#!/bin/sh
# ADR-0020: applied database migrations are immutable. Every migration file of the newest release tag must
# exist unchanged in the working tree; new files may be added. Without a release tag that contains the
# migrations folder the check passes (the Go version has no release yet).
#
# Usage: sh packaging/check-migrations.sh   (run from the repository root, with the git history)
set -eu

DIR=internal/store/migrations
git() { command git -c safe.directory='*' "$@"; }

fail() {
    echo "check-migrations: error: $*" >&2
    exit 1
}

TAG=$(git tag --merged HEAD --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n 1)
if [ -z "$TAG" ]; then
    echo "check-migrations: no release tag yet; nothing to compare"
    exit 0
fi

FILES=$(git ls-tree -r --name-only "$TAG" -- "$DIR")
if [ -z "$FILES" ]; then
    echo "check-migrations: release $TAG has no $DIR; nothing to compare"
    exit 0
fi

failed=0
for f in $FILES; do
    if [ ! -f "$f" ]; then
        echo "check-migrations: $f is in $TAG but was removed" >&2
        failed=1
    elif ! git show "$TAG:$f" | cmp -s - "$f"; then
        echo "check-migrations: $f is in $TAG and was changed; applied migrations are immutable (ADR-0020)" >&2
        failed=1
    fi
done
[ "$failed" -eq 0 ] || fail "migrations differ from release $TAG"

count=$(printf '%s\n' "$FILES" | wc -l | tr -d ' ')
echo "check-migrations: ok: $count migration(s) of $TAG unchanged"
