# Build context: repository root.
#   docker build -f docker/master.Dockerfile -t swarmblock-master .                    (target master, no panel)
#   docker build -f docker/master.Dockerfile --target master-panel -t swarmblock-master:panel .
#                                                  (panel under /usr/share/swarmblock/panel; admin_panel_dir in master.toml)
#   docker build -f docker/master.Dockerfile --target panel -t swarmblock-panel .      (nginx, static panel)
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 ...
# The build stages run on the build platform and cross-compile (CGO_ENABLED=0), so no emulation is needed.

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY packaging/VERSION ./packaging/VERSION
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
      go build -trimpath -ldflags="-s -w -X main.version=$(cat packaging/VERSION)" -o /out/swarmblock-master ./cmd/swarmblock-master \
 && mkdir -p /rootfs/var/lib && mkdir -m 0700 /rootfs/var/lib/swarmblock

FROM --platform=$BUILDPLATFORM node:22-bookworm@sha256:9e8b1147e80ab337b0f2f41bfac690fea276ca07260da6131096cee403152d63 AS panel-build
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
# The panel imports the default scenario package from the repository root (web/src/pages/Scenarios.tsx).
COPY scenarios/default.toml /scenarios/default.toml
RUN npm run build

# Distroless static: no shell, no package manager, runs as UID 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS master-base
COPY --from=build --chown=65532:65532 --chmod=0700 /rootfs/var/lib/swarmblock /var/lib/swarmblock
COPY --from=build /out/swarmblock-master /usr/local/bin/swarmblock-master
USER 65532:65532
WORKDIR /var/lib/swarmblock
VOLUME ["/var/lib/swarmblock"]
EXPOSE 7443 7444 8443
ENTRYPOINT ["/usr/local/bin/swarmblock-master"]
CMD ["run", "--config", "/etc/swarmblock/master.toml"]

# Master with built-in panel: admin_panel_dir = "/usr/share/swarmblock/panel".
FROM master-base AS master-panel
COPY --from=panel-build /web/dist /usr/share/swarmblock/panel

# Static web panel (nginx, non-root, port 8080). Alternative to master-panel.
FROM nginxinc/nginx-unprivileged:1.28-bookworm@sha256:cd33960e98e93d4d63385790ff7f8f5bf2ca95184c581b7f42ae8aea1139fbfc AS panel
COPY docker/panel-nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=panel-build /web/dist /usr/share/nginx/html

# Last stage: the default target of a plain docker build.
FROM master-base AS master
