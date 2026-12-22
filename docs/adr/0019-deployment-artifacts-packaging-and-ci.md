# ADR-0019: Deployment artifacts, packaging and CI

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

The client mostly runs on bare metal or VMs, and the bouncer agent runs with elevated rights on target hosts. The question is which artifacts are built, how the client is packaged, and which CI platform runs the pipelines.

## Decision Drivers

* The client daemon must be installable as a package (requirement of 2026-12-21)
* Simple installation: one binary per role
* The bouncer agent runs with elevated rights, so tampered binaries or updates must not be installable
* Standard container tooling for the large setup
* Lint, dependency and vulnerability checks in CI

## Considered Options

* "Woodpecker for the client packages, GitHub Actions for the other pipelines" (chosen, since 2026-12-21)
* "GitHub Actions for the client packages" (named in the docs as a possible later option)

## Decision Outcome

Chosen option: "Woodpecker for the client packages, GitHub Actions for the other pipelines", because the client daemon must be installable as a package, and the pipeline for the packages runs on Woodpecker for now. The docs state that GitHub Actions may take over the packages later. Concretely:

* **Artifacts:** Linux binaries for `x86_64` and `aarch64`, dynamically linked against glibc ≥ 2.28 (target `*-unknown-linux-gnu.2.28`), built via `cargo-zigbuild` (corrected 2026-12-22; earlier text said statically linked musl, which the build never used). One binary per role (client, master, remote bouncer, bouncer agent). The bouncer agent is additionally built for FreeBSD and Windows, where it is the only binary.
* **Packages:** `.deb` and `.rpm` via `cargo-deb` and `cargo-generate-rpm`, with a systemd unit using hardening directives (`NoNewPrivileges`, `ProtectSystem=strict`, limited `CapabilityBoundingSet`, `SystemCallFilter`).
* **Containers:** OCI images (distroless or scratch), built with Docker or Podman. Since 2026-12-22 Woodpecker builds the images `swarmblock-master` (also `-panel`), `swarmblock-panel` and `swarmblock-bouncer` with `woodpeckerci/plugin-docker-buildx` and pushes them to the Forgejo container registry: a tag `v*` pushes `<version>` and `latest`, a push to `dev` pushes `dev`; other branches only build, pull requests never run (`.woodpecker/docker-images.yml`).
* **Cluster:** Helm chart or Kustomize for the large setup; the master runs as a stateless Deployment.
* **Signed releases:** release artifacts and checksums are signed for all platforms, on Windows additionally with a code signature. Bouncer agent updates are installed only via signed packages that are checked before installation.
* **CI:** Woodpecker for the client packages and, since 2026-12-22, for the container images (`.woodpecker/`). The other pipelines ran on GitHub Actions until they were removed on 2026-12-22 (see More Information).

### Consequences

* Good, because the client daemon is installable as a package, with systemd hardening
* Good, because one statically linked binary per role keeps installation simple
* Good, because the bouncer agent is the only binary for FreeBSD and Windows
* Good, because tampered binaries or updates cannot be installed on the bouncer agent's target host
* Good, because CI runs `clippy`, `rustfmt`, `cargo-deny` and `cargo-audit` for license and CVE checks
* Bad, because `aws-lc-rs` brings a C/ASM dependency, so a C compiler and CMake are needed in the build
* Neutral, because the client daemon and master are Linux only (or server platforms as before), while the bouncer agent also runs on FreeBSD and Windows
* Neutral, because the packages run on Woodpecker for now, and GitHub Actions may follow later

### Confirmation

CI runs `clippy`, `rustfmt`, `cargo-deny` and `cargo-audit` (TECH_STACK.md §2.9). Bouncer agent updates are checked before installation (TECH_STACK.md §2.8).

## Pros and Cons of the Options

### Woodpecker for the client packages, GitHub Actions for the other pipelines

Chosen option as described above.

* Good, because the client packages run on Woodpecker, as required for the package deliverable
* Good, because the other pipelines remain on GitHub Actions
* Bad, because `aws-lc-rs` requires a C compiler and CMake in the build

### GitHub Actions for the client packages

The docs name this as a possible later option: GitHub Actions may take over the packages.

_No pros and cons documented._

## Amendment (2026-12-22, Go rewrite)

Amended 2026-12-22 for the Go version ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)): binaries are static Go builds, cross-compiled by `GOOS` and `GOARCH` with `CGO_ENABLED=0`, so there is no `cargo-zigbuild`, no zig and no glibc floor. The package tool for `.deb` and `.rpm` is open and is decided with the implementation. The checks are `gofmt`, `go vet`, `go test` and `govulncheck`, which replace `clippy`, `rustfmt`, `cargo-deny` and `cargo-audit` ([ADR-0030](0030-packaging-and-ci-for-go.md)). Woodpecker images, signed releases, the bouncer agent platforms and the systemd hardening stay.

## More Information

Sources:

* [TECH_STACK.md §2.8, §2.9, §8 no. 18](../en/TECH_STACK.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Amended 2026-12-22: container images are built and pushed by Woodpecker to the Forgejo container registry (owner decision). The GHCR push in `.github/workflows/release.yml` was removed on the same day (owner decision). With it went the arm64 images, the SBOM and the keyless signature of the images; the Woodpecker images are amd64 only and not signed.

Amended 2026-12-22: the GitHub Actions workflows were removed (owner decision). Woodpecker is the only CI and builds the client packages and the container images. Tests, `govulncheck` and the migration check run locally with `make`. The signed release archives of the master, bouncer and `swarmblockctl` binaries and the GitHub release are gone with the workflows.

Related ADRs:

* ADR-0002: Rust workspace and core crate stack
* ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs
* ADR-0010: Linux client with privilege-separated enforcer and remote bouncer
