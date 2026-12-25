# Remote bouncer image. Build context: repository root.
#   docker build -f docker/bouncer.Dockerfile -t swarmblock-bouncer .
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 ...
# The build stage runs on the build platform and cross-compiles (CGO_ENABLED=0), so no emulation is needed.
# The configuration is not in the image: mount it at /etc/swarmblock/bouncer.toml (packaging/examples).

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
      go build -trimpath -ldflags="-s -w -X main.version=$(cat packaging/VERSION)" -o /out/swarmblock-bouncer ./cmd/swarmblock-bouncer \
 && mkdir -p /rootfs/var/lib && mkdir -m 0700 /rootfs/var/lib/swarmblock-bouncer

# Distroless static: no shell, no package manager, runs as UID 65532.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS bouncer
COPY --from=build --chown=65532:65532 --chmod=0700 /rootfs/var/lib/swarmblock-bouncer /var/lib/swarmblock-bouncer
COPY --from=build /out/swarmblock-bouncer /usr/local/bin/swarmblock-bouncer
USER 65532:65532
WORKDIR /var/lib/swarmblock-bouncer
VOLUME ["/var/lib/swarmblock-bouncer"]
# 8443 pull endpoint, 8444 agent endpoint (mutual TLS), 8445 agent enrollment. Metrics stay on loopback.
EXPOSE 8443 8444 8445
ENTRYPOINT ["/usr/local/bin/swarmblock-bouncer"]
CMD ["run", "--config", "/etc/swarmblock/bouncer.toml"]
