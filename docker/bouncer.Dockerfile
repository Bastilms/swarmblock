# Build-Kontext: Workspace-Root.
#   docker build -f docker/bouncer.Dockerfile -t swarmblock-bouncer .
FROM rust:1-bookworm AS build
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler cmake clang \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p swarmblock-bouncer \
 && mkdir -p -m 0700 /rootfs/var/lib/swarmblock-bouncer

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build --chown=65532:65532 /rootfs/var/lib/swarmblock-bouncer /var/lib/swarmblock-bouncer
COPY --from=build /src/target/release/swarmblock-bouncer /usr/local/bin/swarmblock-bouncer
USER 65532:65532
WORKDIR /var/lib/swarmblock-bouncer
VOLUME ["/var/lib/swarmblock-bouncer"]
ENTRYPOINT ["/usr/local/bin/swarmblock-bouncer"]
CMD ["run", "--config", "/etc/swarmblock/bouncer.toml"]
