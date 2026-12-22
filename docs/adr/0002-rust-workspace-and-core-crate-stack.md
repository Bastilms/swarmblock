# ADR-0002: Rust workspace and core crate stack

Date: 2026-12-21

## Status

superseded by [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md) (2026-12-22): the Go rewrite replaces the Rust crate stack. The Rust version is kept in the branch `rust`.

## Context and Problem Statement

swarmblock is implemented in Rust as a Cargo workspace of `swarmblock-*` crates (proto, core, client, master, cli, bouncer). The crates need a common set of libraries for async runtime, serialization, wire format, errors, IP handling, cryptography, TLS, configuration, CLI and logging. Which crate is used for which purpose?

## Decision Drivers

* Established, standard libraries with broad ecosystem support (stated per crate in TECH_STACK.md §2.1)
* Libraries that other crates depend on, e.g. `tokio` is required by tonic, axum and sqlx
* One library for all cryptographic primitives ("one library for everything")
* Compact, versionable wire format that fits gRPC (`prost`)
* Domain-specific logic is written as own code (scoring engine in `swarmblock-core`)

## Considered Options

* "Crate stack of TECH_STACK.md §2.1 with `aws-lc-rs` as the single crypto library" (chosen)
* "`ed25519-dalek` for Ed25519 signatures"
* "Native `async fn` in traits"

## Decision Outcome

Chosen option: "Crate stack of TECH_STACK.md §2.1 with `aws-lc-rs` as the single crypto library", because each crate has a stated purpose and reason in §2.1. Key points:

* Async runtime `tokio`; serialization `serde`, `serde_json`, `toml`; wire format `prost`; errors `thiserror` (libraries) and `anyhow` (binaries); IP types `ipnet` and `iprange`; config `figment`; CLI `clap`; logging `tracing`, `tracing-subscriber`; `arc-swap` for lock-free config swaps; `time` for TTLs, windows and decay (§8 no. 10).
* Crypto: `aws-lc-rs` for everything (TLS provider, ML-KEM, ML-DSA, Ed25519). `ed25519-dalek` was dropped (§8 no. 29).
* Dyn-compatible async traits use `async-trait`, because `dyn DecisionStore` and `dyn DecisionBus` are needed and native async fn in traits is not dyn-compatible (§2.1).
* Workspace split: `swarmblock-proto`, `swarmblock-core`, `swarmblock-client`, `swarmblock-master`, `swarmblock-cli`, `swarmblock-bouncer` (§2.1).

### Consequences

* Good, because each dependency has a documented reason in TECH_STACK.md §2.1
* Good, because a single crypto library covers TLS provider, key exchange and both signature algorithms
* Bad, because `aws-lc-rs` brings a C/ASM dependency (§2.1, §2.8 reference)
* Neutral, because crate versions are not fixed in the document; the crate names were checked for existence on 2026-12-18

### Confirmation

Pin the `aws-lc-rs` version and check it on updates (§2.1, §8 no. 29). ML-DSA-65 is used via the stable module `aws_lc_rs::signature` (from `aws-lc-rs` 1.20 on), without the `unstable` feature. Crate names were verified against the crates.io API on 2026-12-18 (§10).

## Pros and Cons of the Options

### Crate stack of TECH_STACK.md §2.1 with `aws-lc-rs` as the single crypto library

* Good, because every crate has a stated purpose and reason in §2.1
* Good, because one crypto library covers TLS, ML-KEM, ML-DSA and Ed25519
* Bad, because `aws-lc-rs` is a C/ASM dependency

### `ed25519-dalek` for Ed25519 signatures

_No pros and cons documented._

Dropped in favour of `aws-lc-rs` for all cryptography (§8 no. 29).

### Native `async fn` in traits

* Bad, because it is not dyn-compatible, while `dyn DecisionStore` and `dyn DecisionBus` are needed (§2.1)

## More Information

* [TECH_STACK.md §2.1, §8 no. 10, §8 no. 29](../en/TECH_STACK.md)
* Decision table as of 2026-12-18 (TECH_STACK.md §8).
* Related: ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs; ADR-0005: One master binary with small and large mode behind storage traits
