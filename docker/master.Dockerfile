# Build-Kontext: Workspace-Root.
#   docker build -f docker/master.Dockerfile -t swarmblock-master .     (Standard-Target "master", ohne Panel)
#   docker build -f docker/master.Dockerfile --target master-panel -t swarmblock-master:panel .  (Panel unter /usr/share/swarmblock/panel; in master.toml admin_panel_dir setzen)
FROM rust:1-bookworm AS build
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler cmake clang \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p swarmblock-master \
 && mkdir -p /rootfs/var/lib/swarmblock /rootfs/etc/swarmblock

FROM node:22-bookworm AS panel-build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build

FROM gcr.io/distroless/cc-debian12:nonroot AS master-base
COPY --from=build --chown=65532:65532 /rootfs/var/lib/swarmblock /var/lib/swarmblock
COPY --from=build /src/target/release/swarmblock-master /usr/local/bin/swarmblock-master
USER 65532:65532
WORKDIR /var/lib/swarmblock
VOLUME ["/var/lib/swarmblock"]
EXPOSE 7443 7444 8443
ENTRYPOINT ["/usr/local/bin/swarmblock-master"]
CMD ["run", "--config", "/etc/swarmblock/master.toml"]

# Master mit eingebautem Panel: admin_panel_dir = "/usr/share/swarmblock/panel".
FROM master-base AS master-panel
COPY --from=panel-build /web/dist /usr/share/swarmblock/panel

# Statisches Webpanel (nginx, non-root, Port 8080). Alternative zu master-panel (Master mit admin_panel_dir).
FROM nginxinc/nginx-unprivileged:1.28-bookworm AS panel
COPY docker/panel-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=panel-build /web/dist /usr/share/nginx/html

FROM master-base AS master
