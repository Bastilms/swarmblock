# ADR-0030: Packaging and CI for Go

Date: 2026-12-22

## Status

accepted

Amends [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md).

## Context and Problem Statement

[ADR-0019](0019-deployment-artifacts-packaging-and-ci.md) builds the Rust binaries with `cargo-zigbuild` for glibc 2.28, packages them with `cargo-deb` and `cargo-generate-rpm`, and checks them with `cargo-deny` and `cargo-audit`. The Go version ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)) needs none of these tools for the binaries.

Question: how are the Go binaries built, packaged and checked in CI?

## Decision Drivers

* Static binaries without a C toolchain and without a glibc floor
* Packages for `x86_64` and `aarch64` as before
* The bouncer agent for FreeBSD and Windows as before
* Vulnerability check for Go modules

## Considered Options

* "Static binaries with `go build`, cross-compiled per GOOS and GOARCH; `govulncheck` for vulnerabilities" (chosen)
* "Keep `cargo-zigbuild` style cross-builds with a C toolchain"

## Decision Outcome

Chosen option: "Static binaries with `go build`, cross-compiled per GOOS and GOARCH; `govulncheck` for vulnerabilities", because Go cross-compiles without a C toolchain, and the static binaries have no glibc floor. Concretely:

* Binaries are built with `go build` for each target by setting `GOOS` and `GOARCH`, with `CGO_ENABLED=0`. There is no zig, no glibc version floor and no separate target volume.
* Packages `.deb` and `.rpm` for `x86_64` and `aarch64`, as in [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md), with the same systemd unit hardening. The tool that builds the packages is not chosen in this ADR; it is decided with the implementation.
* The bouncer agent is cross-compiled for FreeBSD and Windows, as before.
* Container images are built by Woodpecker and pushed to the Forgejo registry, as in the amendment of [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md) (amd64, not signed).
* Release artifacts and checksums are signed, and the Windows code signature stays, as in [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md).
* CI checks: `gofmt -l` is empty, `go vet` and `go test` pass, and `govulncheck` replaces `cargo-deny` and `cargo-audit`. `govulncheck` is the vulnerability check.

### Consequences

* Good, because binaries are static and need no C compiler, CMake or zig
* Good, because one toolchain builds every target
* Good, because `govulncheck` checks the Go modules against the Go vulnerability database
* Bad, because the package tool is still open, so the packaging step is not defined yet
* Bad, because a binary built without the race detector (`CGO_ENABLED=0`) gets no race check in CI

### Confirmation

* Planned with the CI pipeline: a build of each target with `GOOS`/`GOARCH` that fails on a build error; `govulncheck` on every pull request
* Planned with the packaging: a check that each binary is static (no dynamic interpreter, no C library)

## Pros and Cons of the Options

### Static binaries with `go build`; `govulncheck` (chosen)

* Good, because no C toolchain and no glibc floor
* Good, because one toolchain for all targets
* Bad, because the packaging tool is still open

### Keep cross-builds with a C toolchain

* Good, because it matches the Rust setup
* Bad, because the Go build needs no C toolchain, so this would add a dependency that the Go version does not need

## More Information

* Amends [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md): the artifact build (static Go binaries instead of `cargo-zigbuild` for glibc 2.28), the package tool (open), the checks (`gofmt`, `go vet`, `go test`, `govulncheck` instead of `clippy`, `rustfmt`, `cargo-deny`, `cargo-audit`). Woodpecker images, signed releases, the bouncer agent platforms and the systemd hardening stay.
* Related: [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md), [ADR-0029](0029-dependencies-and-storage-for-go.md)
