# Dev-Image fuer lokale Builds/Tests ohne Host-Installation (siehe Makefile).
# Bauen: docker build -f docker/dev.Dockerfile -t swarmblock-dev docker
FROM rust:1-bookworm
# hadolint ignore=DL3008
RUN rustup component add clippy rustfmt \
 && apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler cmake clang nftables sqlite3 \
 && rm -rf /var/lib/apt/lists/*
