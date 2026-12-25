# ADR-0005: One master binary with small and large mode behind storage traits

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

The master must serve two setups: a small one (1 to a few hundred clients, one host) and a large one (up to 10,000+ clients, several stateless instances). Should there be one binary or two, and how are the differences in storage and fan-out handled?

## Decision Drivers

* Small setup: zero operating overhead, one binary, `systemctl start`, one config file (§2.5, §4.2)
* Large setup: replication, partitioning and operational experience of PostgreSQL (§2.5)
* Large setup: up to 10,000+ clients per master, and more through additional instances (§4.2)
* The core knows only traits (§4.1)
* Horizontal scaling through stateless instances, with the database as the only coordination point (§4.3)

## Considered Options

* "One master binary, mode selected by configuration and Cargo features, storage and bus behind traits" (chosen)
* "Distributed consensus between master instances (Raft or similar)"
* "ORM for the persistence layer"

## Decision Outcome

Chosen option: "One master binary, mode selected by configuration and Cargo features, storage and bus behind traits", because the master binary is controlled via configuration and Cargo features, and the core knows only traits (§4.1).

Trait-based backends (§4.1):

| Trait | Small | Large |
|---|---|---|
| `DecisionStore` | SQLite (`sqlx`) | PostgreSQL (`sqlx`) |
| `DecisionBus` | `tokio::sync::broadcast` | NATS JetStream (see ADR-0006) |
| Counters/rate limits | In-memory (`governor`, `moka`) | Valkey (see ADR-0006) |

* Persistence uses `sqlx` with a shared query layer (trait) and one implementation per backend; migrations use `sqlx migrate` with a separate set per backend (§2.5).
* No ORM is used (§2.5).
* No distributed consensus between master instances is part of the design; the database is the only coordination point (§4.3).
* The local client state also uses `sqlx` with SQLite (§8 no. 21).

### Consequences

* Good, because one binary serves both setups (§2.5, §4.1)
* Good, because the small setup needs no external dependency and has zero operating overhead (§2.5)
* Good, because storage and bus are exchangeable behind traits (§4.1)
* Bad, because the small setup has no high availability; the mitigation is a backup of the SQLite file, with `litestream` optional (§4.2)
* Neutral, because the database is the only coordination point between large-setup instances (§4.3)

### Confirmation

Backend selection is done by configuration and Cargo features (§4.1). `sqlx` queries are checked at compile time per backend (§2.5).

## Pros and Cons of the Options

### One master binary, mode selected by configuration and Cargo features (chosen)

* Good, because one binary for both setups
* Good, because small setups need no external services
* Good, because backends are exchangeable behind traits
* Bad, because the small setup has no high availability

### Distributed consensus between master instances (Raft or similar)

_No pros and cons documented._

Deliberately not part of the draft; the database is the only coordination point (§4.3).

### ORM for the persistence layer

* Bad, because for two backends a shared query layer (trait) with one implementation each is simpler than an ORM (§2.5)

Deliberately not used (§2.5).

## Amendment (2026-12-22)

Amended 2026-12-22 for the Go version ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)): the storage traits `Store`, `Bus` and `KeyStore` stay. The small mode uses `modernc.org/sqlite` instead of `sqlx`, with no ORM and no compile-time query check. Go has no Cargo features; the mode is selected by configuration. The large-mode backends (PostgreSQL, NATS JetStream, Valkey) are part of the tech stack and are built as soon as the rest is finished ([ADR-0029](0029-dependencies-and-storage-for-go.md)). The migration rule of [ADR-0020](0020-applied-database-migrations-are-immutable.md) counts from the first Go release.

Amended 2026-12-25: the instances of the large mode are not equal and not stateless. One main master does the scoring and the jobs, a standby takes over, helpers for the client connections follow ([ADR-0031](0031-one-main-master-with-helpers-in-the-large-mode.md)). PostgreSQL is built: the same store code runs on both databases, with one set of migrations each and statements in the SQLite placeholder style that are rebound for PostgreSQL. The section `[postgres]` in the configuration selects it.

## More Information

* [TECH_STACK.md §2.5, §4.1–4.3, §8 no. 21](../en/TECH_STACK.md)
* Decision table as of 2026-12-18 (TECH_STACK.md §8).
* Related: ADR-0006: NATS JetStream as bus and Valkey as KV store in the large setup; ADR-0019: Deployment artifacts, packaging and CI
