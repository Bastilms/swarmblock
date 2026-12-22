# ADR-0007: gRPC data path, REST admin API and signed blocklist distribution

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Clients, bouncers and peers exchange signals and blocklists with the master, operators administer the master, and the blocklist must be distributed so that receivers can verify it. Which transport and API are used for each path, and how is the blocklist protected against forgery and rollback?

## Decision Drivers

* Server streaming for deltas without polling; Protobuf saves bandwidth with 10,000+ clients; HTTP/2 multiplexing (§3)
* Admin API is easy to script, suitable for browser and curl, and separate from the data path (§3)
* Receivers must not enforce unverified lists; invalid lists are discarded (§3)
* An old but validly signed snapshot must not be able to reverse allow overrides and revocations (§3)

## Considered Options

* "gRPC server streaming with mTLS for the data path, REST admin API, hybrid-signed snapshots and deltas with rollback protection" (chosen)
* "Polling for blocklist deltas"

## Decision Outcome

Chosen option: "gRPC server streaming with mTLS for the data path, REST admin API, hybrid-signed snapshots and deltas with rollback protection", because server streaming delivers deltas without polling and Protobuf keeps bandwidth low with 10,000+ clients (§3).

Paths (§3):

* **Client to master, bouncer to master:** gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) with hybrid channel binding. Identity (client ID, zone and role `client`, `bouncer` or `small_setup`) is derived from the certificate of the own CA. Peer and community roles come only from the locally configured peer table. The role `bouncer` must not send signals.
* **Master to master:** gRPC, mTLS plus hybrid channel binding and hybrid signatures at payload level, so that signatures remain verifiable when messages are forwarded by third parties.
* **Admin:** REST (`axum`), JSON, OpenAPI, on a separate listener, bound by default to loopback or a management network, TLS mandatory, rate-limited for authentication and write endpoints, all writes logged in the audit log.
* **Blocklist sync:** `Subscribe(from_version)` delivers a first snapshot if the cursor is too old, then deltas, each with a monotonic `version` per zone.
* **Fallback pull:** HTTPS GET of a hybrid-signed snapshot, for environments in which long-lived HTTP/2 streams are not possible.

Signature and rollback protection (§3, ARCHITECTURE.md §2.3, §6.4):

* The master signs every snapshot and delta hybrid (Ed25519 + ML-DSA-65). The signature covers `zone_id`, `version` and `valid_until`.
* Clients, bouncer agents and, where the target allows it, proxy plugins check both signature parts against the pinned hybrid master key, plus zone, version monotonicity and `valid_until`, before enforcing. Invalid lists are discarded; the last valid state stays active until it expires.
* Receivers accept only snapshots with `version` at least the last accepted version and a still-valid `valid_until`.
* The enforcer persists the last accepted version in `state_dir` (default `/var/lib/swarmblock-enforcer`); the bouncer keeps a version file, reset deliberately with `run --reset-rollback-state`. `valid_until` defaults to 1 hour.

### Consequences

* Good, because deltas are delivered without polling, and a reconnect with `from_version` is lossless (§3, §4.3)
* Good, because Protobuf and HTTP/2 multiplexing are used for the data path (§3)
* Good, because an old but validly signed snapshot cannot reverse allow overrides and revocations (§3)
* Bad, because the plain-text endpoint `/v1/blocklist.txt` is unsigned (ARCHITECTURE.md §2.3)
* Bad, because targets without a verification option (file/HTTP providers, remote-API targets) trust the remote bouncer (§3)
* Neutral, because the fallback pull is needed for environments without long-lived streams (§3)

### Confirmation

Clients, bouncer agents and proxy plugins check signature, zone, version monotonicity and `valid_until` before enforcing (§3). The enforcer checks the passed-on snapshots itself (ARCHITECTURE.md §2.3). The persisted rollback state is kept in `state_dir` (ARCHITECTURE.md §6.4).

## Pros and Cons of the Options

### gRPC server streaming with mTLS, REST admin API, hybrid-signed snapshots and deltas (chosen)

* Good, because deltas are delivered without polling
* Good, because Protobuf and HTTP/2 multiplexing suit 10,000+ clients
* Good, because rollback protection prevents reversal of overrides and revocations
* Bad, because a fallback pull path is needed for environments without long-lived HTTP/2 streams
* Bad, because the unsigned plain-text endpoint exists alongside the signed endpoints

### Polling for blocklist deltas

* Bad, because the chosen design uses server streaming for deltas "without polling" (§3)

No further drawbacks are documented.

## Amendment (2026-12-22)

Amended 2026-12-22: the statement that receivers keep the last valid state until it expires no longer ends the enforcement of its blocks at `valid_until`. While the master is unreachable, a client, remote bouncer or bouncer agent keeps the blocks of the last valid list until each block's own expiry, also after `valid_until` and after a restart or reboot. New lists are still accepted only with a valid signature, version and `valid_until` (ADR-0025).

## Amendment (2026-12-22, Go rewrite)

Amended 2026-12-22 for the Go version ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)): the data path is no longer gRPC with Protobuf. It is JSON over HTTP/2, with a long-lived response per stream and a cursor per receiver ([ADR-0027](0027-json-over-http2-instead-of-grpc.md)). `Subscribe(from_version)`, server streaming and the Protobuf messages are replaced. The REST admin API, the hybrid-signed lists and the rollback protection stay. The mutual TLS with channel binding is replaced by ML-DSA-65 certificates; hybrid signatures stay for relayed data ([ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)).

## More Information

* [TECH_STACK.md §3](../en/TECH_STACK.md)
* [ARCHITECTURE.md §2.3, §6.4](../en/ARCHITECTURE.md)
* Decision table as of 2026-12-18 (TECH_STACK.md §8).
* Related: ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs; ADR-0009: Internal CA per master and abstract key store; ADR-0010: Linux client with privilege-separated enforcer and remote bouncer
