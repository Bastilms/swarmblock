# ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs

Date: 2026-12-21

## Status

superseded by [ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md) (2026-12-22): connection authentication uses ML-DSA-65 certificates, and hybrid signatures stay only for relayed and persistent data. `aws-lc-rs` is no longer used.

## Context and Problem Statement

swarmblock's own communication paths (client, remote bouncer, master-to-master, admin API, enrollment, pull endpoint, CLI) and its signed data (signal batches, decisions, snapshots, scenario packages, community proposals) are to be protected against quantum attacks. Question: which key exchange, which signature scheme and which cryptographic library are used, and how strictly is post-quantum (PQ) protection enforced?

## Decision Drivers

* Own paths must not fall back to a classical key exchange (TLS 1.3, single group `X25519MLKEM768`, no classical fallback)
* Authentication must hold even if one algorithm is broken: an attacker must break both Ed25519 and ML-DSA-65
* Symmetric keys are 256-bit, because Grover's algorithm halves the effective strength of symmetric keys
* ML-DSA-65 is used via the stable module `aws_lc_rs::signature`, so no `unstable` feature is needed
* One cryptographic library for all primitives (TLS provider, ML-KEM, ML-DSA, Ed25519)

## Considered Options

* Hybrid PQ TLS (`X25519MLKEM768` only) and hybrid signatures (Ed25519 AND ML-DSA-65) with `aws-lc-rs` (chosen)
* `prefer-post-quantum` feature of `rustls` (classical fallback remains)
* `ed25519-dalek` for the Ed25519 part (dropped)

## Decision Outcome

Chosen option: "Hybrid PQ TLS (`X25519MLKEM768` only) and hybrid signatures (Ed25519 AND ML-DSA-65) with `aws-lc-rs`".

* TLS: `rustls` 0.23 with the provider `aws-lc-rs`, TLS 1.3 only, single key-exchange group `X25519MLKEM768` on all own paths. Only the cipher suites `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` are allowed. Session resumption and 0-RTT are disabled on own paths.
* Signatures: every application-level signature is hybrid (AND): Ed25519 and ML-DSA-65 must both verify. Each message type uses a unique context label (`CTX_*`).
* Library: `aws-lc-rs` is used for the TLS provider, ML-KEM, ML-DSA and Ed25519. The ML-DSA-65 API is available from `aws-lc-rs` 1.20 on. The version is pinned and checked on updates.
* The `prefer-post-quantum` feature is not sufficient, because a classical fallback would remain. `ed25519-dalek` is dropped.
* Third-party components: infrastructure (PostgreSQL, Valkey, NATS, the web-panel reverse proxy) is mandatory PQ. External connections (browsers, cloud and appliance APIs, list downloads, OIDC) are best effort.

### Consequences

* Good, because an attacker must break both Ed25519 and ML-DSA to forge a signature (ARCHITECTURE.md §6.1, TECH_STACK.md §5.11)
* Good, because own paths have no classical fallback for key exchange (TECH_STACK.md §5.11)
* Good, because symmetric keys are 256-bit, since Grover's algorithm halves the effective strength of symmetric keys (TECH_STACK.md §5.11)
* Bad, because hybrid keys and signatures are much larger: hybrid public key 1,984 B (Ed25519 32 B + ML-DSA-65 1,952 B), hybrid signature 3,373 B (64 B + 3,309 B). Batching of signals is therefore more important (TECH_STACK.md §6.6)
* Bad, because `aws-lc-rs` brings a C/ASM dependency (TECH_STACK.md §2.8, §5.11)
* Bad, because X.509 certificates remain classical (Ed25519, `rcgen`); no Rust crate supports hybrid X.509 certificates, so certificates alone are not PQ-protected (TECH_STACK.md §5.11)
* Bad, because the pull endpoint's token path has no hybrid channel binding: proxy plugins and providers have no hybrid key, so this is the one documented exception to "own paths strictly" (TECH_STACK.md §5.11)
* Bad, because external connections are only best-effort PQ-protected, and the browser login to the web panel is best effort (TECH_STACK.md §5.9, §5.11)
* Neutral, because infrastructure connections to non-PQ-capable software fail rather than fall back (TECH_STACK.md §5.11)

### Confirmation

* The master logs and checks the negotiated key-exchange group at startup; enforcement of infrastructure connections is by configuration (TECH_STACK.md §5.11)
* Location of the TLS provider configuration: `swarmblock-core/src/tls.rs` (`crypto_provider`); location of the hybrid signature code: `swarmblock-core/src/crypto.rs`; location of the channel binding code: `swarmblock-core/src/channel_binding.rs` (ARCHITECTURE.md §6.1)
* A test enforces the uniqueness of the context labels, so that signatures cannot be used across message types (ARCHITECTURE.md §6.1)
* Version pin of `aws-lc-rs` is checked on every update (TECH_STACK.md §5.11)

## Pros and Cons of the Options

### Hybrid PQ TLS and hybrid signatures with aws-lc-rs

* Good, because an attacker must break both Ed25519 and ML-DSA-65 (TECH_STACK.md §5.11)
* Good, because there is no classical fallback on own paths (TECH_STACK.md §5.11)
* Good, because ML-DSA-65 is available via the stable module, without the `unstable` feature (TECH_STACK.md §5.11)
* Bad, because hybrid keys and signatures are significantly larger than pure Ed25519 (TECH_STACK.md §6.6)
* Bad, because of the C/ASM dependency (TECH_STACK.md §2.8)

### `prefer-post-quantum` feature of `rustls`

* Bad, because a classical fallback would remain (TECH_STACK.md §5.11)

_No pros documented._

### `ed25519-dalek` for the Ed25519 part

_No pros and cons documented._ The source documents state only that `ed25519-dalek` is dropped (TECH_STACK.md §8 no. 29).

## More Information

Sources:
* [TECH_STACK.md §5.11, §6.6, §8 no. 26–30](../en/TECH_STACK.md)
* [ARCHITECTURE.md §6.1](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0009 Internal CA per master and abstract key store; ADR-0007 gRPC data path, REST admin API and signed blocklist distribution.
