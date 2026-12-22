# ADR-0026: Rewrite in Go as a fresh start

Date: 2026-12-22

## Status

accepted

Supersedes [ADR-0002](0002-rust-workspace-and-core-crate-stack.md).

## Context and Problem Statement

The owner decided on 2026-12-22 to rewrite swarmblock in Go. The Rust version (release v0.1.2) is kept in the branch `rust`. The Go version is built in the branch `go` as a fresh start: it does not have to be compatible with Rust installations, their keys, their database or their protocol.

The owner decided the switch. The technical effects, measured on the reference tree (the Rust code of release v0.1.2, 2026-12-22):

* 132,125 lines of Rust in 205 `.rs` files, of which 36,064 lines are in separate test files and about 22,000 lines in inline `#[cfg(test)]` modules. About 74,000 lines are non-test code.
* 62 distinct crate names in the `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` of the eight crates (58 in `[dependencies]` alone).
* Go 1.27 has TLS with `X25519MLKEM768`, ML-KEM and ML-DSA in its standard library (per the owner's brief; see [ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)).
* Go binaries are static with `CGO_ENABLED=0`, without a C toolchain. The Rust build needs a C compiler and CMake for `aws-lc-rs` ([ADR-0019](0019-deployment-artifacts-packaging-and-ci.md)).

Question: how is the rewrite done, and what happens to the Rust version and the existing decisions?

## Decision Drivers

* Less code to write, review and keep secure
* No compatibility layer that would keep unnecessary code alive
* Behaviour stays the same where the ADRs define it
* Build without a C toolchain

## Considered Options

* "Stay with Rust"
* "Go fresh start, no compatibility with Rust" (chosen)
* "Go, compatible with Rust installations (same database, protocol and keys)"

## Decision Outcome

Chosen option: "Go fresh start, no compatibility with Rust", because the owner wants the Go version without the Rust constraints. Compatibility would keep the Rust database, protocol and key formats in the code. Concretely:

* The whole swarmblock is rewritten in Go. The Rust code is kept in the branch `rust`; the Go code is built in `go`.
* There is no compatibility with Rust installations: no protocol, database schema or key format is shared.
* Rules for the Go code: the smallest complete solution; the standard library first; no interface with one implementation, except `Store`, `Bus` and `KeyStore`, which stay for the planned large mode (PostgreSQL, NATS, Valkey, HSM, see [ADR-0029](0029-dependencies-and-storage-for-go.md)); one place per rule; no code that is not needed by an accepted ADR.
* The behaviour ADRs stay in force: [ADR-0003](0003-dual-license-apache-2-0-mit.md), [ADR-0004](0004-hierarchical-zones-and-federated-community.md), [ADR-0010](0010-linux-client-with-privilege-separated-enforcer-and-remote-bouncer.md) to [ADR-0018](0018-observability-and-optional-web-panel.md), and [ADR-0020](0020-applied-database-migrations-are-immutable.md) to [ADR-0025](0025-keep-blocks-until-their-own-expiry-without-the-master.md). The transport and crypto decisions change through [ADR-0027](0027-json-over-http2-instead-of-grpc.md) to [ADR-0030](0030-packaging-and-ci-for-go.md).
* [ADR-0020](0020-applied-database-migrations-are-immutable.md) counts again from the first Go release. Migrations of the Rust version are not part of the Go database.

### Consequences

* Good, because the code base is much smaller, and fewer dependencies have to be kept secure
* Good, because the Go build is static and needs no C toolchain
* Good, because the behaviour rules of the ADRs stay the same, so the Rust test cases remain the reference for the Go tests
* Bad, because the rewrite takes time, and every behaviour has to be ported and tested again
* Bad, because a Go program cannot use the race detector with `CGO_ENABLED=0`, so data races are checked by review and reasoning, not by `go test -race`
* Bad, because Rust installations cannot be upgraded in place; a move from v0.1.2 needs a new install and new keys

### Confirmation

* `gofmt -l` is empty, `go vet` and `go test` pass for each package (checks named in the shared rules of the rewrite)
* Vulnerability check with `govulncheck` ([ADR-0030](0030-packaging-and-ci-for-go.md))
* The tests of each ported behaviour use the test cases of the Rust tests that still apply
* Review checklist: a new dependency or a new interface needs an ADR or the list in [ADR-0029](0029-dependencies-and-storage-for-go.md)

## Pros and Cons of the Options

### Stay with Rust

* Good, because no rewrite is needed and the code is tested
* Bad, because the code base stays at about 74,000 lines of non-test code and 62 crate names, and the C/ASM dependency stays

### Go fresh start, no compatibility with Rust (chosen)

* Good, because the code and dependencies can be kept small from the start
* Good, because no compatibility code is kept
* Bad, because the rewrite has to be tested again from the start

### Go, compatible with Rust installations

* Good, because existing installations could be upgraded in place
* Bad, because the Rust database, protocol and key formats would stay in the Go code, which is the code the owner wants to avoid

## More Information

* Replaces [ADR-0002](0002-rust-workspace-and-core-crate-stack.md): the Rust crate stack.
* Amends nothing else; the changes of the transport, crypto, storage and packaging decisions are [ADR-0027](0027-json-over-http2-instead-of-grpc.md) (amends [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md)), [ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md) (supersedes [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md)), [ADR-0029](0029-dependencies-and-storage-for-go.md) (amends [ADR-0005](0005-one-master-binary-with-storage-traits.md), [ADR-0006](0006-nats-jetstream-bus-and-valkey-kv-store.md), [ADR-0009](0009-internal-ca-per-master-and-abstract-key-store.md)) and [ADR-0030](0030-packaging-and-ci-for-go.md) (amends [ADR-0019](0019-deployment-artifacts-packaging-and-ci.md)).
* Measurements: `wc -l` and a count of `[dependencies]`, `[dev-dependencies]` and `[build-dependencies]` entries in the Rust workspace, 2026-12-22. Lines in inline test modules are counted from the first `#[cfg(test)]` line to the end of the file, which is an approximation.
