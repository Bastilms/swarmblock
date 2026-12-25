# ADR-0031: One main master with helpers in the large mode

Date: 2026-12-25

## Status

accepted

Amends [ADR-0005](0005-one-master-binary-with-storage-traits.md) and [ADR-0006](0006-nats-jetstream-bus-and-valkey-kv-store.md).

## Context and Problem Statement

The large mode runs several master instances on one PostgreSQL database. The scoring board, the reporter quorum, the trust ledger, the peer connections and the jobs live in the memory of one process. With several equal instances, the signals of one attack would be split between them, the quorum would be missed, and rate limits would multiply.

Question: how do several instances share the work?

## Decision Drivers

* A block needs the signals of all clients of a zone in one place
* A failed master is replaced without manual work
* The limit of one process is mostly the number of client streams, not the scoring
* Little new code in the security-relevant parts

## Considered Options

* "One main master with helpers" (chosen)
* "All masters equal, with one owner per zone"

## Decision Outcome

Chosen option: "One main master with helpers", because the scoring, the jobs and the peer connections stay as they are and run in exactly one place (owner's decision, 2026-12-25). Concretely:

* One instance is the main master. It holds a session advisory lock in PostgreSQL. It runs the scoring, the jobs, the peer and community connections and the admin API.
* If it fails, another instance takes the lock and becomes the main master. It loads its state from the database.
* Every write transaction of the main master checks an epoch that a take-over raises. A main master that was cut off cannot write any more.
* Helpers serve the client connections from the database and pass signals to the main master. They are built after the main master with standby.
* All instances use the same keys. The CA key and the signing key are files that the operator copies once. Keys that are made later (TOTP, access root, community link) are in the database, sealed with the passphrase, so a take-over finds them. The database is bound to the master's signing key.

### Consequences

* Good, because the quorum, the trust and the limits stay exact
* Good, because a standby gives failover before the helpers exist
* Bad, because the scoring does not grow beyond one process
* Bad, because the scores in memory are lost at a take-over, as they are at a restart today; active blocks are in the database and stay
* Bad, because two key files and the passphrase must be copied to every instance

### Confirmation

* Tests with two instances on one database: the second one waits, takes over, and a late write of the first one is refused

## Pros and Cons of the Options

### One main master with helpers (chosen)

* Good, because one writer and one scoring board need no new coordination
* Bad, because the main master is the limit for signals

### All masters equal, with one owner per zone

* Good, because the scoring of different zones is spread over the instances
* Bad, because ownership, forwarding and handover per zone are needed in almost every part of the master
