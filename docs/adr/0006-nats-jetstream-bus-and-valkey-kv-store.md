# ADR-0006: NATS JetStream as bus and Valkey as KV store in the large setup

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

In the large setup, several stateless master instances must distribute decisions to each other (delta from a version onward) and share counters, dedup sets and rate-limit state. Which technology serves as the message bus, and which as the shared key-value store?

## Decision Drivers

* Persistent streams with consumer cursors map "delta from version X" naturally (§2.6)
* Shared counters, dedup sets and rate-limit state across instances (§2.5)
* Both fan-out modes sit behind the same `DecisionBus` trait; Valkey serves only as KV store, not as bus (§2.6)
* Post-quantum requirement: clients of NATS, PostgreSQL and Valkey connect via `rustls` and offer only X25519MLKEM768 (§2.5, §2.6)

## Considered Options

* "NATS JetStream via `async-nats` as bus; Valkey as KV store for counters and rate limits" (chosen)
* "Valkey streams as bus"

## Decision Outcome

Chosen option: "NATS JetStream via `async-nats` as bus; Valkey as KV store for counters and rate limits", because JetStream provides persistent streams with consumer cursors, which map the "delta from version X" semantics directly (§2.6), and Valkey provides shared counters, dedup sets and rate-limit state across instances (§2.5).

* Small setup: in-process bus (`tokio::sync::broadcast`) and in-memory counters (`governor`, `moka`) (§2.6, §4.1).
* Large setup: NATS JetStream as `DecisionBus`; Valkey via `redis` for counters and rate limits (§2.5, §4.1).
* Valkey streams as bus were dropped (§8 no. 6).

### Consequences

* Good, because consumer cursors map "delta from version X" directly (§2.6)
* Good, because counters, dedup sets and rate-limit state are shared across instances (§2.5)
* Bad, because the NATS server must be built with Go ≥ 1.24 (§2.6)
* Bad, because PostgreSQL and Valkey must be built against OpenSSL ≥ 3.5 and configured with X25519MLKEM768 (§2.5)
* Neutral, because both modes sit behind the same `DecisionBus` trait (§2.6)

### Confirmation

Own paths use strict enforcement and infrastructure is mandatory: enforcement by configuration plus a check of the negotiated key-exchange group at master startup (§8 no. 30). The OpenSSL and Go version requirements are listed in §2.5 and §2.6.

## Pros and Cons of the Options

### NATS JetStream via `async-nats` as bus (chosen)

* Good, because persistent streams with consumer cursors map "delta from version X" naturally
* Bad, because the NATS server must be built with Go ≥ 1.24

### Valkey streams as bus

_No pros and cons documented._

Dropped (§8 no. 6). Valkey serves exclusively as KV store (§2.5, §2.6).

### Valkey as KV store for counters and rate limits (chosen)

* Good, because counters, dedup sets and rate-limit state are shared across instances
* Bad, because it must be built against OpenSSL ≥ 3.5 and configured with X25519MLKEM768

## Amendment (2026-12-22)

Amended 2026-12-22 for the Go version: NATS JetStream and Valkey stay the planned large-mode technologies. They are part of the tech stack and are built as soon as the rest is finished; their Go client packages are added to the allowed list then ([ADR-0029](0029-dependencies-and-storage-for-go.md)). The small mode keeps in-process fan-out and in-memory counters.

Amended 2026-12-25: with one main master ([ADR-0031](0031-one-main-master-with-helpers-in-the-large-mode.md)), counters and limits stay in the memory of that master. NATS JetStream and Valkey are needed only when helpers serve the client connections. How they are used then is decided with the helpers.

## More Information

* [TECH_STACK.md §2.5 (Valkey row and PQ note), §2.6, §8 no. 6, no. 7, no. 30](../en/TECH_STACK.md)
* Decision table as of 2026-12-18 (TECH_STACK.md §8).
* Related: ADR-0005: One master binary with small and large mode behind storage traits; ADR-0008: Post-quantum hybrid TLS and signatures with aws-lc-rs
