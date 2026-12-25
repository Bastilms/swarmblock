# ADR-0028: ML-DSA-65 certificates and signatures for relayed data

Date: 2026-12-22

## Status

accepted

Supersedes [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md).

## Context and Problem Statement

[ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md) protects the own paths with post-quantum TLS and signs every application message with Ed25519 AND ML-DSA-65. The signatures were checked per connection (channel binding) and per signal batch and peer envelope. The certificates of the internal CA were classical Ed25519 certificates, because no Rust crate supported hybrid or ML-DSA certificates ([ADR-0009](0009-internal-ca-per-master-and-abstract-key-store.md)).

Go 1.27 supports ML-DSA keys in `crypto/x509` and `crypto/tls`. On 2026-12-22 a test showed mutual TLS over HTTP/2 with ML-DSA-65 certificates, and the refusal of a classical client (owner's test, per the rewrite brief).

Question: how are connections authenticated and which data is signed once the standard library provides ML-DSA certificates?

## Decision Drivers

* Use the standard library for TLS and certificates
* Keep the post-quantum key exchange without any classical fallback
* Keep signatures where data outlives a connection or is relayed
* State any weakening of the security properties openly

## Considered Options

* "Keep the self-made channel binding and the signature per batch and envelope" (the state of [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md))
* "ML-DSA-65 certificates for mutual TLS; hybrid signatures only for relayed and persistent data" (chosen)
* "Ed25519 AND ML-DSA-65 certificates, with a self-made hybrid certificate format"

## Decision Outcome

Chosen option: "ML-DSA-65 certificates for mutual TLS; hybrid signatures only for relayed and persistent data", because the standard library now covers the connection authentication, and the signatures that outlive a connection still need the hybrid check. Concretely:

* TLS 1.3 with `X25519MLKEM768` only on all own paths, no fallback, as in [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md).
* The internal CA of each master issues certificates with ML-DSA-65 keys. Mutual TLS authenticates the peer. The self-made channel binding and the signature per request are dropped.
* Hybrid signatures (Ed25519 AND ML-DSA-65, both must verify) stay for everything that outlives a connection or is relayed: block lists, control frames, scenario packages, decisions, revocations, the key directory and community messages between masters.
* Browser and external paths (OIDC, SMTP, downloads, cloud APIs, syslog) use Go's default TLS settings, which prefer post-quantum key exchange.
* The pull endpoint of the remote bouncer is the one exception to the ML-DSA-65 certificates on own paths: its consumers (curl, nginx, Traefik) cannot verify ML-DSA-65, so it uses an ordinary PEM certificate, with the same post-quantum-only key exchange and no fallback.
* The connection to PostgreSQL in the large mode is the second exception (owner's decision, 2026-12-25): the server uses an ECDSA certificate. Go 1.27 does not offer ML-DSA for certificate signatures in the way OpenSSL 3.5 expects, so an ML-DSA certificate of the server is refused. The key exchange stays `X25519MLKEM768` only, so recorded traffic stays protected. The exception ends when both sides support ML-DSA certificates.
* Post-quantum security on own paths is not optional: there is no switch for a classical fallback, and every listener and client has a test that refuses a classical peer (owner's requirement, 2026-12-22).
* External connections that end up with a classical key exchange are counted in a metric per path and logged once per target, so that an operator sees them. Syslog over TLS can be limited to post-quantum key exchange (`pq_only`).

Changed security property, stated openly: the authentication of a connection now rests on ML-DSA-65 alone, where before it rested on Ed25519 AND ML-DSA-65. A forged connection could report false signals, but it could not forge a list, because lists and the other relayed data stay hybrid-signed. Signals are no longer provable to third parties. No feature used this.

### Consequences

* Good, because the self-made channel binding, the per-batch and per-envelope signatures and their code are gone
* Good, because certificates and TLS come from the standard library
* Good, because lists, control frames and scenario packages keep the hybrid check that the enforcers verify
* Bad, because connection authentication depends on one algorithm (ML-DSA-65); a break of ML-DSA-65 would allow a forged connection, though not a forged list
* Bad, because signals cannot be proved to a third party any more
* Bad, because hybrid signatures are large (public key 1,984 B, signature 3,373 B, [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md)) and are checked only where they are needed

### Confirmation

* Verified on 2026-12-22 (owner's test): mutual TLS over HTTP/2 with ML-DSA-65 certificates works, and a classical client is refused
* Planned with the implementation: a list with a valid ML-DSA-65 part and an invalid Ed25519 part is refused; each signed message type has its own context label

## Pros and Cons of the Options

### Self-made channel binding and per-batch signatures (state of [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md))

* Good, because connection authentication holds on two algorithms
* Bad, because the code is large, and the standard library now covers the same connection authentication

### ML-DSA-65 certificates for mutual TLS; hybrid signatures for relayed data (chosen)

* Good, because the standard library carries the connection authentication
* Good, because relayed data keeps two algorithms
* Bad, because the connection depends on one algorithm, as stated above

### Hybrid certificates with a self-made format

* Good, because two algorithms on the connection
* Bad, because a certificate format of our own has to be specified, tested and kept secure

## More Information

* Supersedes [ADR-0008](0008-post-quantum-hybrid-tls-and-signatures-with-aws-lc-rs.md) as a whole.
* Certificates: [ADR-0009](0009-internal-ca-per-master-and-abstract-key-store.md) is amended by [ADR-0029](0029-dependencies-and-storage-for-go.md) for the key store; the certificate algorithm is set here.
* Related: [ADR-0007](0007-grpc-data-path-rest-admin-api-and-signed-blocklist-distribution.md), [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md), [ADR-0027](0027-json-over-http2-instead-of-grpc.md)
