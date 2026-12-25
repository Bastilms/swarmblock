# Everything runs in containers; the host needs only Docker. Version: packaging/VERSION.
#
#   make check                          gofmt, go vet, go test (golang container)
#   make race                           race detector (CGO_ENABLED=1, gcc is in the golang image)
#   make test-root                      enrollment as root with a separate service user
#   make vuln                           govulncheck, pinned
#   make build                          static binaries for the Docker host platform in dist/bin
#   make bouncer-cross                  bouncer and swarmblockctl for FreeBSD and Windows (amd64) in dist/bouncer
#   make web                            web typecheck, lint, tests, build, npm audit
#   make migrations                     applied SQL migrations unchanged since the last release tag (ADR-0020)
#   make images                         master, master-panel and panel images (docker build, IMAGE_PLATFORM)
#   make lint-ci                        Woodpecker lint, hadolint
#   make client-packages                .deb and .rpm of swarmblock-client and swarmblockctl, x86_64 and aarch64,
#                                       and the macOS binaries of swarmblockctl (darwin arm64 and amd64)
#   make client-packages-test           static checks of the packages and the macOS binaries
#   make client-packages-install-test   install tests in debian 12/13, ubuntu 24.04/26.04 and rockylinux:9
#   make client-publish-test            publish.sh against the local Forgejo mock (alpine)
#   make client-packages-repo-test      repository test: real Forgejo, guests install, upgrade and remove (slow)

DOCKER ?= docker
# The buildx plugin. Needed for the multi-arch build in Woodpecker and for `make images` (BuildKit).
BUILDX ?= $(DOCKER) buildx
GO_IMAGE ?= golang:1.27.5-trixie
NODE_IMAGE ?= node:22-bookworm
ALPINE_IMAGE ?= alpine:3.22
HADOLINT_IMAGE ?= hadolint/hadolint:latest
WOODPECKER_IMAGE ?= woodpeckerci/woodpecker-cli:v3
GOVULNCHECK_VERSION ?= v1.11.0
# Image names (lower case): IMAGE_NS=swarmblock gives swarmblock-master:latest, swarmblock-master:panel, swarmblock-panel:latest.
IMAGE_NS ?= swarmblock
IMAGE_PLATFORM ?= $(shell $(DOCKER) version --format '{{.Server.Os}}/{{.Server.Arch}}')
PKG_DIR ?= dist/client-packages
# The version the client reports with --version (-X main.version).
APP_VERSION := $(shell tr -d ' \n' < packaging/VERSION)

PROJECT = -v "$(CURDIR)":/work -w /work
GO_CACHE = -v swarmblock-gomod:/go/pkg/mod -v swarmblock-gocache:/root/.cache/go-build
GO_RUN = $(DOCKER) run --rm $(PROJECT) $(GO_CACHE) -e CGO_ENABLED=0 $(GO_IMAGE)

.PHONY: check fmt-check vet test test-root race vuln build bouncer-cross web migrations images lint-ci \
        client-packages client-packages-x86_64 client-packages-aarch64 client-packages-darwin \
        client-packages-test client-packages-install-test client-publish-test client-packages-repo-test

check: fmt-check vet test

fmt-check:
	$(GO_RUN) sh -c 'out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi'

vet:
	$(GO_RUN) go vet ./...

test:
	$(GO_RUN) go test ./...

# The race detector needs cgo; the golang image has gcc.
race:
	$(DOCKER) run --rm $(PROJECT) $(GO_CACHE) -e CGO_ENABLED=1 $(GO_IMAGE) go test -race -timeout 60m ./...

# These tests need root, a service user and the built binaries; `go test` alone skips them.
test-root:
	$(DOCKER) run --rm $(PROJECT) $(GO_CACHE) -e CGO_ENABLED=0 -e SWARMBLOCK_SERVICE_USER=svc \
	  -e SWARMBLOCK_ROOT_ENROLL_BIN=/opt/swb/swarmblock-client -e SWARMBLOCK_BOUNCER_BIN=/opt/swb/swarmblock-bouncer $(GO_IMAGE) \
	  sh -c 'useradd -r svc && mkdir -p /opt/swb && go build -ldflags="-X main.version=$(APP_VERSION)" -o /opt/swb/ ./cmd/swarmblock-client ./cmd/swarmblock-bouncer && go test -count=1 -v -run AsRootAndAsServiceUser ./internal/client'

vuln:
	$(GO_RUN) go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

build:
	$(GO_RUN) sh -c 'go build -trimpath -ldflags="-s -w -X main.version=$(APP_VERSION)" -o dist/bin/ ./cmd/swarmblock-master ./cmd/swarmblock-client ./cmd/swarmblock-bouncer ./cmd/swarmblockctl'

# The bouncer runs on FreeBSD (pf) and Windows as an agent too; one directory per platform, no cgo.
bouncer-cross:
	$(GO_RUN) sh -c 'for os in freebsd windows; do GOOS=$$os GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=$(APP_VERSION)" -o dist/bouncer/$$os-amd64/ ./cmd/swarmblock-bouncer ./cmd/swarmblockctl || exit 1; done'

# The panel includes scenarios/default.toml, so the container needs the whole project.
web:
	$(DOCKER) run --rm $(PROJECT)/web $(NODE_IMAGE) \
	  sh -c 'npm ci && npm run typecheck && npm run lint && npm test && npm run build && npm audit --omit=dev'

migrations:
	$(DOCKER) run --rm $(PROJECT) $(GO_IMAGE) sh packaging/check-migrations.sh

# Built for the Docker host platform (IMAGE_PLATFORM). The multi-arch build with buildx runs in Woodpecker.
images:
	$(BUILDX) build --load --platform $(IMAGE_PLATFORM) -f docker/master.Dockerfile --target master -t $(IMAGE_NS)-master:latest .
	$(BUILDX) build --load --platform $(IMAGE_PLATFORM) -f docker/master.Dockerfile --target master-panel -t $(IMAGE_NS)-master:panel .
	$(BUILDX) build --load --platform $(IMAGE_PLATFORM) -f docker/master.Dockerfile --target panel -t $(IMAGE_NS)-panel:latest .
	$(BUILDX) build --load --platform $(IMAGE_PLATFORM) -f docker/bouncer.Dockerfile --target bouncer -t $(IMAGE_NS)-bouncer:latest .

lint-ci:
	$(DOCKER) run --rm -v "$(CURDIR)":/w -w /w $(WOODPECKER_IMAGE) lint --strict .woodpecker/client-packages.yml
	$(DOCKER) run --rm -v "$(CURDIR)":/w -w /w $(WOODPECKER_IMAGE) lint --strict --plugins-privileged woodpeckerci/plugin-docker-buildx .woodpecker/docker-images.yml
	$(DOCKER) run --rm -i $(HADOLINT_IMAGE) < docker/master.Dockerfile
	$(DOCKER) run --rm -i $(HADOLINT_IMAGE) < docker/bouncer.Dockerfile

# Client packages (see packaging/README.md). One architecture per container run.
client-packages: client-packages-x86_64 client-packages-aarch64 client-packages-darwin

client-packages-x86_64:
	$(GO_RUN) sh packaging/client/build.sh x86_64 $(PKG_DIR)

client-packages-aarch64:
	$(GO_RUN) sh packaging/client/build.sh aarch64 $(PKG_DIR)

client-packages-darwin:
	$(GO_RUN) sh packaging/client/build.sh darwin $(PKG_DIR)

client-packages-test:
	$(GO_RUN) sh -c 'sh packaging/client/install-tools.sh && sh packaging/client/test-packages.sh $(PKG_DIR) x86_64 && sh packaging/client/test-packages.sh $(PKG_DIR) aarch64 && sh packaging/client/test-packages.sh $(PKG_DIR) darwin'

# Runs natively only for the host architecture; test-install.sh skips the other one.
client-packages-install-test:
	sh packaging/client/test-install.sh $(PKG_DIR) aarch64
	sh packaging/client/test-install.sh $(PKG_DIR) x86_64

client-publish-test:
	$(DOCKER) run --rm -v "$(CURDIR)/packaging/client":/client:ro $(ALPINE_IMAGE) sh /client/tests/publish-mock-test.sh

# Real Forgejo and systemd guests in Docker; pulls the guest images if missing. See the script for the steps.
client-packages-repo-test:
	DOCKER="$(DOCKER)" sh packaging/client/tests/repo-test.sh
