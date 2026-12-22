#!/bin/sh
# Installs the system packages that test-packages.sh needs (rpm, rpm2cpio, cpio). Idempotent.
# The build needs no system package: Go and nfpm (pinned in build.sh) are used from the container image.
#
# Intended to run inside the golang container (Woodpecker step or `make client-packages-test`), never on
# the host. Needs root for apt-get and network access to the Debian mirror.
set -eu

missing=""
for tool in rpm rpm2cpio cpio; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
    echo "install-tools: installing system packages (missing:$missing)"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends rpm rpm2cpio cpio
fi
rpm --version
