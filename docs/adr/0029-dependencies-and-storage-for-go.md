# ADR-0029: Dependencies and storage for Go

Date: 2026-12-22

## Status

accepted

Amends [ADR-0005](0005-one-master-binary-with-storage-traits.md), [ADR-0006](0006-nats-jetstream-bus-and-valkey-kv-store.md) and [ADR-0009](0009-internal-ca-per-master-and-abstract-key-store.md).

## Context and Problem Statement

The Rust version uses about 62 crate names ([ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)). The Go version needs a small, fixed set of third-party packages, and a storage design that does not carry the planned large mode (PostgreSQL, NATS JetStream, Valkey, HSM, proxy plugins, Helm, Grafana) into the small version.

Question: which third-party packages are allowed, which Rust libraries are replaced by what, and how are the storage interfaces kept?

## Decision Drivers

* Standard library first; a package is added only when the standard library cannot do the job
* Pure Go build with `CGO_ENABLED=0`
* The owner keeps the large mode in the plan, so the storage and bus interfaces must stay
* No interface with one implementation, except where a planned implementation is named

## Considered Options

* "Allowed list of packages; everything else needs a new ADR; interfaces `Store`, `Bus` and `KeyStore` kept" (chosen)
* "Only the standard library"
* "Keep the Rust library set as close as possible, using Go equivalents"

## Decision Outcome

Chosen option: "Allowed list of packages; everything else needs a new ADR; interfaces `Store`, `Bus` and `KeyStore` kept", because the allowed list fixes the dependencies, and the three interfaces keep the planned large mode possible without a second design. Concretely:

* Allowed packages: `modernc.org/sqlite`, `github.com/BurntSushi/toml`, `golang.org/x/crypto` (argon2), `golang.org/x/time/rate`, `golang.org/x/net/idna`, `golang.org/x/text` (NFKC), `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`. `github.com/go-jose/go-jose/v4` comes with `go-oidc`. Any other package needs its own ADR.
* Added for the large mode on 2026-12-25: `github.com/jackc/pgx/v5` (PostgreSQL driver, used through `database/sql`). The standard library has no PostgreSQL driver.
* Large mode only: `github.com/jackc/pgx/v5` (with its `pgconn` and `stdlib` packages, used through `database/sql`) for the PostgreSQL implementation of `Store`. It is pure Go, maintained, and takes the `tls.Config` that the required hybrid TLS needs (`X25519MLKEM768` only, TLS 1.3). It comes with `jackc/pgpassfile`, `jackc/pgservicefile`, `jackc/puddle/v2` and `golang.org/x/sync`; no other package is added.
* `CGO_ENABLED=0` for all builds.
* SQLite through `modernc.org/sqlite`, for master and client state. This replaces `sqlx` ([ADR-0005](0005-one-master-binary-with-storage-traits.md)). There is no ORM and no compile-time query check.
* The interfaces `Store`, `Bus` and `KeyStore` stay, each with one implementation in the small version. The large mode (PostgreSQL for `Store`, NATS JetStream for `Bus`, Valkey for counters, an HSM or secret manager for `KeyStore`) is part of the tech stack. PostgreSQL, NATS and Valkey are built as soon as the rest of the Go version is finished (owner's decision, 2026-12-22). Their client packages are recorded in this ADR when they are added.
* Replaced by the standard library or by our own code, not by a package:

| Rust library | Go replacement |
|---|---|
| gRPC and Protobuf | `net/http` with JSON ([ADR-0027](0027-json-over-http2-instead-of-grpc.md)) |
| Docker SDK | plain HTTP over the Docker Unix socket |
| inotify | polling of the file |
| Prometheus client | the Prometheus text format written directly |
| systemd library | `journalctl` as a process |
| interface crate | `net` |

### Consequences

* Good, because the allowed list is short and every package has a stated reason
* Good, because the interfaces keep the planned large mode possible without a rewrite of the core
* Good, because `modernc.org/sqlite` needs no C compiler
* Bad, because the interfaces have one implementation each until the large mode is built; this is the deliberate exception to the "no interface with one implementation" rule
* Bad, because pure-Go SQLite is slower than the C version. Not measured
* Bad, because polling of the file is less immediate than inotify, and `journalctl` is an extra process. Not measured

### Confirmation

* Review checklist: `go.mod` is checked against the allowed list in every pull request
* Each new package needs a line in this ADR or a new ADR

## Pros and Cons of the Options

### Allowed list; interfaces kept (chosen)

* Good, because the dependencies are known and few
* Good, because the large mode fits later
* Bad, because the interfaces are unused variants for now

### Only the standard library

* Good, because no packages to check
* Bad, because the SQLite driver, the TOML parser, the OIDC client and the argon2 hash are not in the standard library, and writing them would be more code than the allowed list

### Go equivalents of the Rust set

* Good, because the same structure as before
* Bad, because it carries the Rust dependency count into the Go version

## More Information

* Amends [ADR-0005](0005-one-master-binary-with-storage-traits.md): the storage traits stay; `sqlx` is replaced by `modernc.org/sqlite`; the large-mode backends are built after the small mode. The statement that the mode is selected by Cargo features no longer applies: Go has no Cargo features, the mode is set by configuration.
* Amends [ADR-0006](0006-nats-jetstream-bus-and-valkey-kv-store.md): NATS JetStream and Valkey stay the planned large-mode technologies. They are built after the small mode, and their Go client packages are added to the allowed list then.
* Amends [ADR-0009](0009-internal-ca-per-master-and-abstract-key-store.md): the `KeyStore` interface stays, with the encrypted file as its one implementation for now. PKCS#11 (`cryptoki`) is not in the allowed list and comes with the HSM work. Certificates are ML-DSA-65 and no longer Ed25519 ([ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)); the hybrid channel binding of enrollment is dropped there too.
* Related: [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md), [ADR-0027](0027-json-over-http2-instead-of-grpc.md)
