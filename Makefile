# Alle Ziele laufen im Dev-Image (docker/dev.Dockerfile); lokal wird nichts installiert.
# Einmalig:  make dev-image
DOCKER ?= docker
DEV_IMAGE ?= swarmblock-dev
TOOLS_VOLUME ?= swarmblock-tools
CARGO_VOLUMES = -v swarmblock-cargo-registry:/usr/local/cargo/registry -v swarmblock-target:/work/target
RUN = $(DOCKER) run --rm $(CARGO_VOLUMES) -v "$(CURDIR)":/work -w /work

.PHONY: dev-image check test nft-test web deny images lint-ci client-packages client-packages-x86_64 client-packages-aarch64 client-packages-test client-packages-install-test

# Linux packages of swarmblock-client (.deb/.rpm); see packaging/README.md. Build and static tests run in
# the dev image; the output directory is git-ignored. One architecture per container run.
PKG_DIR ?= dist/client-packages
PKG_RUN = $(DOCKER) run --rm --name swb-pkg -v "$(CURDIR)":/work -v swarmblock-cargo:/usr/local/cargo/registry -v swarmblock-target:/target -v $(TOOLS_VOLUME):/tools -e CARGO_TARGET_DIR=/target/pkg -e SWB_TOOLS_DIR=/tools -e SWB_TOOLS_TARGET_DIR=/target/pkg-tools -w /work $(DEV_IMAGE)

dev-image:
	$(DOCKER) build -f docker/dev.Dockerfile -t $(DEV_IMAGE) docker

check:
	$(RUN) $(DEV_IMAGE) sh -c 'cargo fmt --all -- --check && cargo clippy --workspace --all-targets --all-features --locked -- -D warnings'

test:
	$(RUN) $(DEV_IMAGE) cargo test --workspace --all-features --locked

# Braucht CAP_NET_ADMIN im Container.
nft-test:
	$(RUN) --cap-add NET_ADMIN $(DEV_IMAGE) cargo test -p swarmblock-client --all-features --locked -- --ignored

web:
	$(DOCKER) run --rm -v "$(CURDIR)/web":/web -w /web node:22-bookworm \
	  sh -c 'npm ci && npm run typecheck && npm run lint && npm test && npm run build && npm audit --omit=dev'

# cargo-deny/cargo-audit werden einmalig in das Volume $(TOOLS_VOLUME) installiert (nicht auf den Host).
deny:
	$(RUN) -v $(TOOLS_VOLUME):/tools -e CARGO_INSTALL_ROOT=/tools -e PATH=/tools/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin $(DEV_IMAGE) \
	  sh -c 'command -v cargo-deny >/dev/null || cargo install --locked cargo-deny cargo-audit; cargo deny --locked check && cargo audit --deny warnings --ignore RUSTSEC-2023-0071 --ignore RUSTSEC-2026-0543'

images:
	$(DOCKER) build -f docker/master.Dockerfile -t swarmblock-master:latest .
	$(DOCKER) build -f docker/master.Dockerfile --target panel -t swarmblock-panel:latest .
	$(DOCKER) build -f docker/master.Dockerfile --target master-panel -t swarmblock-master:panel .
	$(DOCKER) build -f docker/bouncer.Dockerfile -t swarmblock-bouncer:latest .

lint-ci:
	$(DOCKER) run --rm -v "$(CURDIR)":/repo -w /repo rhysd/actionlint:latest
	$(DOCKER) run --rm -i hadolint/hadolint < docker/master.Dockerfile
	$(DOCKER) run --rm -i hadolint/hadolint < docker/bouncer.Dockerfile
	$(DOCKER) run --rm -i hadolint/hadolint < docker/dev.Dockerfile

# Client packages (see packaging/README.md).
client-packages: client-packages-x86_64 client-packages-aarch64

client-packages-x86_64:
	$(PKG_RUN) sh -c 'sh packaging/client/install-tools.sh && sh packaging/client/build.sh x86_64 $(PKG_DIR) && sh packaging/client/test-packages.sh $(PKG_DIR) x86_64'

client-packages-aarch64:
	$(PKG_RUN) sh -c 'sh packaging/client/install-tools.sh && sh packaging/client/build.sh aarch64 $(PKG_DIR) && sh packaging/client/test-packages.sh $(PKG_DIR) aarch64'

# Static checks of the packages (metadata, contents, ELF, glibc) in the dev image.
client-packages-test:
	$(PKG_RUN) sh -c 'sh packaging/client/install-tools.sh --system-only && sh packaging/client/test-packages.sh $(PKG_DIR) x86_64 && sh packaging/client/test-packages.sh $(PKG_DIR) aarch64'

# Install tests in debian:12-slim and rockylinux:9 (only the Docker CLI is used).
client-packages-install-test:
	sh packaging/client/test-install.sh $(PKG_DIR) aarch64
	sh packaging/client/test-install.sh $(PKG_DIR) x86_64
