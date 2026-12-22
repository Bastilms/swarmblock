# Architecture Decision Records

This directory contains Architecture Decision Records (ADRs) for swarmblock.

## What is an ADR?

An Architectural Decision Record (ADR) captures an important architectural decision made along with its context and consequences. ADRs help teams understand why decisions were made and provide a historical record of architectural evolution.

## ADR Index

| ID | Title | Status | Date |
|----|-------|--------|------|
| [0001](0001-use-madr-for-architecture-decision-records.md) | Use MADR for Architecture Decision Records | accepted | 2026-12-21 |
| [0002](0002-rust-workspace-and-core-crate-stack.md) | Rust workspace and core crate stack | accepted | 2026-12-21 |
| [0003](0003-dual-license-apache-2-0-mit.md) | Dual license Apache-2.0 / MIT | accepted | 2026-12-21 |
| [0004](0004-hierarchical-zones-and-federated-community.md) | Hierarchical zones and federated community without central operator | accepted | 2026-12-21 |
| [0005](0005-one-master-binary-with-storage-traits.md) | One master binary with small and large mode behind storage traits | accepted | 2026-12-21 |
| [0006](0006-nats-jetstream-bus-and-valkey-kv-store.md) | NATS JetStream as bus and Valkey as KV store in the large setup | accepted | 2026-12-21 |
| [0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md) | gRPC data path, REST admin API and signed blocklist distribution | accepted | 2026-12-21 |
| [0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md) | Post-quantum hybrid TLS and signatures with aws-lc-rs | accepted | 2026-12-21 |
| [0009](0009-internal-ca-per-master-and-abstract-key-store.md) | Internal CA per master and abstract key store | accepted | 2026-12-21 |
| [0010](0010-linux-client-with-privilege-separated-enforcer-and-remote-bouncer.md) | Linux client with privilege-separated enforcer and remote bouncer | accepted | 2026-12-21 |
| [0011](0011-log-sources-detection-scenarios-and-ipv6-prefix-handling.md) | Log sources, detection scenarios and IPv6 prefix handling | accepted | 2026-12-21 |
| [0012](0012-diversity-based-quorum-and-trust-model.md) | Diversity-based quorum and trust model | accepted | 2026-12-21 |
| [0013](0013-data-minimization-and-per-connection-send-receive-modes.md) | Data minimization and per-connection send/receive modes | accepted | 2026-12-21 |
| [0014](0014-access-master-with-self-service-enrollment-for-small-setups.md) | Access master with self-service enrollment for small setups | accepted | 2026-12-21 |
| [0015](0015-admin-authentication-and-role-based-authorization.md) | Admin authentication and role-based authorization | accepted | 2026-12-21 |
| [0016](0016-allowlists-never-block-and-limits-for-manual-block-overrides.md) | Allowlists, never-block and limits for manual block overrides | accepted | 2026-12-21 |
| [0017](0017-dry-run-mode-for-clients-bouncers-zones-and-master.md) | Dry-run mode for clients, bouncers, zones and master | accepted | 2026-12-21 |
| [0018](0018-observability-and-optional-web-panel.md) | Observability and optional web panel | accepted | 2026-12-21 |
| [0019](0019-deployment-artifacts-packaging-and-ci.md) | Deployment artifacts, packaging and CI | accepted | 2026-12-21 |
| [0020](0020-applied-database-migrations-are-immutable.md) | Applied database migrations are immutable | accepted | 2026-12-22 |
| [0021](0021-size-and-count-limits-before-decoding-and-expensive-work.md) | Size and count limits apply before decoding and before expensive work | accepted | 2026-12-22 |
| [0022](0022-penalties-and-block-lifting-only-for-accountable-data.md) | Penalties and block lifting only for data the actor is accountable for | accepted | 2026-12-22 |
| [0023](0023-revocation-before-removal-and-atomic-retried-state-changes.md) | Revocation before removal; multi-step state changes are atomic and retried | accepted | 2026-12-22 |
| [0024](0024-design-rules-for-the-web-panel.md) | Design rules for the web panel | accepted | 2026-12-22 |
| [0025](0025-keep-blocks-until-their-own-expiry-without-the-master.md) | Keep blocks until their own expiry when the master is unreachable | accepted | 2026-12-22 |

## Status Legend

| Status | Description |
|--------|-------------|
| proposed | Decision is under consideration |
| accepted | Decision has been approved and is active |
| deprecated | Decision is no longer recommended |
| superseded | Decision has been replaced by another ADR |
| rejected | Decision was considered but not adopted |

## Creating New ADRs

Use the `/adr-new` command to create a new ADR:

```
/adr-new "Title of the decision"
```

## ADR Summary

### ADR-0001: Use MADR for Architecture Decision Records

Architectural decisions in swarmblock are recorded as Markdown ADRs in MADR (full variant) format in docs/adr/, numbered with 4 digits.

### ADR-0002: Rust workspace and core crate stack

The chosen option is the crate stack of TECH_STACK.md §2.1 with `aws-lc-rs` as the single crypto library.

### ADR-0003: Dual license Apache-2.0 / MIT

The chosen option is dual licensing under Apache-2.0 / MIT.

### ADR-0004: Hierarchical zones and federated community without central operator

The chosen option is a federated community of equal community masters from different operators that peer with each other, without a central operator.

### ADR-0005: One master binary with small and large mode behind storage traits

The chosen option is one master binary whose mode is selected by configuration and Cargo features, with storage and bus behind traits.

### ADR-0006: NATS JetStream as bus and Valkey as KV store in the large setup

The chosen option is NATS JetStream via `async-nats` as the bus and Valkey as the KV store for counters and rate limits.

### ADR-0007: gRPC data path, REST admin API and signed blocklist distribution

The chosen option is gRPC server streaming with mTLS for the data path, a REST admin API, and hybrid-signed snapshots and deltas with rollback protection.

### ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs

The chosen option is hybrid post-quantum TLS (`X25519MLKEM768` only) and hybrid signatures (Ed25519 AND ML-DSA-65) implemented with `aws-lc-rs`.

### ADR-0009: Internal CA per master and abstract key store

The chosen option is an own internal CA per master issuing client and bouncer certificates, with an abstract `KeyStore` trait for CA and signing keys.

### ADR-0010: Linux client with privilege-separated enforcer and remote bouncer

The chosen option is a Linux-only client daemon with a privilege-separated enforcer, plus a separate remote bouncer for targets with a remote API, pull endpoints for targets without one, and a read-only bouncer agent for FreeBSD and Windows.

### ADR-0011: Log sources, detection scenarios and IPv6 prefix handling

The chosen option is log sources for files, journald, TCP-only syslog, and Docker and Kubernetes container logs, with signed anchored scenarios, per-scenario IPv6 handling, and scenario distribution via master-signed packages.

### ADR-0012: Diversity-based quorum and trust model

The chosen option is diversity-based quorum with trust weighting, a zone-size-dependent `k`, and peer and community quorums with independent `operator_id` values.

### ADR-0013: Data minimization and per-connection send/receive modes

The chosen option is per-connection `send_enabled` and `receive_mode` settings with minimal data scope, with "share-only" as a preset.

### ADR-0014: Access master with self-service enrollment for small setups

The chosen option is a self-service access master with single-use enrollment tokens for small setups.

### ADR-0015: Admin authentication and role-based authorization

The chosen option is local users with password and TOTP plus optional OIDC (admin panel OIDC not yet implemented), API tokens for the CLI, and a scoped role model (viewer, operator, admin).

### ADR-0016: Allowlists, never-block and limits for manual block overrides

The chosen option is layered allowlists, never-block sets, and limits for manual block overrides, with wide overrides restricted to `admin`. Amended 2026-12-22: known-service lists may be as wide as /8 (IPv4) and /19 (IPv6); the 20 % rule compares with the last list an operator confirmed, so small automatic changes cannot add up.

### ADR-0017: Dry-run mode for clients, bouncers, zones and master

The chosen option is a read-only `dry_run` switch per client, bouncer, zone and master, combined by logical OR and distributed as signed control frames.

### ADR-0018: Observability and optional web panel

The chosen option is an optional separate web panel alongside the CLI, REST API and Grafana, with logs via `tracing`, traces via OpenTelemetry, and metrics via Prometheus on a separate listener.

### ADR-0019: Deployment artifacts, packaging and CI

The chosen option is Woodpecker for the client packages and GitHub Actions for the other pipelines, with glibc-linked Linux binaries (glibc ≥ 2.28; corrected from musl), `.deb`/`.rpm` packages and OCI images. Amended 2026-12-22: Woodpecker also builds the container images and pushes them to the Forgejo container registry.

### ADR-0020: Applied database migrations are immutable

The chosen option is that from v0.1.0 on, released migrations are never edited, not even their comments, and every change is a new migration, with a planned CI check against released tags.

### ADR-0021: Size and count limits apply before decoding and before expensive work

The chosen option is a byte limit per RPC and message type, checked before decoding (for example the heartbeat limit in `heartbeat_limit.rs`), with cheap checks ordered before expensive ones and counts bounded on the wire.

### ADR-0022: Penalties and block lifting only for data the actor is accountable for

The chosen option is to penalize a peer only for its own signature, origin or message format, and to change existing blocks only on operator-verified or authenticated data, so a changed client address raises an alarm until an operator confirms it.

### ADR-0023: Revocation before removal; multi-step state changes are atomic and retried

The chosen option is to store the revocation before any local removal (fail-closed), to apply a local multi-step change in one store transaction, and to record failed steps and retry them with backoff.

### ADR-0024: Design rules for the web panel

The chosen option is own design rules for every visual change of the web panel: one neutral graphite ramp, teal as the only accent for the primary action, focus and time lines, a thin time-left line for blocks, tokens in `web/src/styles.css`, no external resources, and no new component library.

### ADR-0025: Keep blocks until their own expiry when the master is unreachable

The chosen option is to keep the blocks of the last valid list, each until its own expiry, while the master is unreachable, also after `valid_until` has passed and after a restart or reboot; after a reboot they are set without a control frame only if the master was not in dry run when they were stored.
