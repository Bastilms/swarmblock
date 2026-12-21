# Alle Ziele laufen im Dev-Image (docker/dev.Dockerfile); lokal wird nichts installiert.
# Einmalig:  make dev-image
DOCKER ?= docker
DEV_IMAGE ?= swarmblock-dev
TOOLS_VOLUME ?= swarmblock-tools
CARGO_VOLUMES = -v swarmblock-cargo-registry:/usr/local/cargo/registry -v swarmblock-target:/work/target
RUN = $(DOCKER) run --rm $(CARGO_VOLUMES) -v "$(CURDIR)":/work -w /work

.PHONY: dev-image check test nft-test web deny images lint-ci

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
	  sh -c 'command -v cargo-deny >/dev/null || cargo install --locked cargo-deny cargo-audit; cargo deny --locked check && cargo audit --deny warnings --ignore RUSTSEC-2026-0459 --ignore RUSTSEC-2023-0071 --ignore RUSTSEC-2026-0543'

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
