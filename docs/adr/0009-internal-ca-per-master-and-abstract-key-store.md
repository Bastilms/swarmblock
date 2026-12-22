# ADR-0009: Internal CA per master and abstract key store

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Each master must issue certificates to its clients and bouncers, pin its peers, and hold the signing and CA keys used for blocklists, control information and scenario packages. Question: which certificate authority model is used, and where are CA and signing keys stored?

## Decision Drivers

* Clients and bouncers pin the master CA (fingerprint from the enrollment token) and the hybrid master key (key ID from the token) (ARCHITECTURE.md §6.2)
* Private keys are created on the client and never leave it; the master only issues the certificate (ARCHITECTURE.md §3)
* Masters pin each other per peer; there is no shared CA (ARCHITECTURE.md §6.2)
* Key storage must fit the setup size: strict file permissions for small setups, secret manager or HSM/TPM for large and community setups (TECH_STACK.md §8 no. 25)
* Client certificates have a default validity of 7 days (ARCHITECTURE.md §6.2)

## Considered Options

* Own internal CA per master, client and bouncer certificates issued by it, and an abstract `KeyStore` trait for CA and signing keys (chosen)
* Shared root CA across masters (rejected: "no shared root CA")

## Decision Outcome

Chosen option: "Own internal CA per master, client and bouncer certificates issued by it, and an abstract `KeyStore` trait for CA and signing keys".

* Each master has its own internal CA for its clients and bouncers. Certificates are classical Ed25519 certificates (`rcgen`). Master-to-master connections use a pinned certificate and a hybrid key per peer.
* CA and signing keys are accessed through the trait `KeyStore`. The default backend is an encrypted file with strict file permissions (small setups). Optionally a secret manager or PKCS#11 (HSM/TPM) is used for large and community setups; PKCS#11 is accessed via `cryptoki`.
* Enrollment: the client adopts the CA from the response only if its fingerprint matches the token. The master performs the hybrid channel binding during enrollment, and the client checks it against the token fingerprint before pinning the hybrid master key.
* Rotation of the hybrid master key: the new key is announced signed by the old key; clients, bouncers and peers accept it only in this way.

### Consequences

* Good, because private keys of clients and bouncers never leave the host (ARCHITECTURE.md §3)
* Good, because there is no shared root CA, so no single CA trust spans several masters (TECH_STACK.md §8 no. 15)
* Good, because CA and signing keys are accessed through the `KeyStore` trait, which allows different storage backends (TECH_STACK.md §8 no. 25)
* Neutral, because the key backend depends on the setup size (encrypted file for small setups, secret manager or HSM/TPM for large and community setups)
* Neutral, because client certificates have a default validity of 7 days (ARCHITECTURE.md §6.2)
* Bad, because the certificates themselves are classical; PQ protection of authentication comes only from the hybrid channel binding (ARCHITECTURE.md §6.1, TECH_STACK.md §5.11)

### Confirmation

* The enforcer rejects its config and key files (`enforcer.toml`, `master.pub`) if they are symlinks, group- or world-writable, not owned by root or the enforcer, or owned by the IPC peer UID (ARCHITECTURE.md §6.3)
* Key files of clients are stored with mode `0600` under `state_dir/keys`; pinned values are stored in `state.db`; `master.pub` is owned by root (ARCHITECTURE.md §3)
* The client aborts enrollment if the CA fingerprint or the hybrid channel binding does not match the token (ARCHITECTURE.md §3)

## Pros and Cons of the Options

### Own internal CA per master and abstract key store

* Good, because private keys stay on the client (ARCHITECTURE.md §3)
* Good, because no shared root CA exists (TECH_STACK.md §8 no. 15)
* Bad, because certificates are classical and not PQ-protected by themselves (TECH_STACK.md §5.11)

### Shared root CA across masters

_No pros and cons documented._ The source documents state only that no shared root CA is used (TECH_STACK.md §8 no. 15).

## Amendment (2026-12-22)

Amended 2026-12-22 for the Go version: the `KeyStore` interface stays, with the encrypted file as its one implementation for now. PKCS#11 (HSM/TPM) comes with the HSM work and its own ADR ([ADR-0029](0029-dependencies-and-storage-for-go.md)). Certificates carry ML-DSA-65 keys instead of Ed25519 keys, and the hybrid channel binding of enrollment is dropped ([ADR-0028](0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)). The internal CA per master and the rule that no CA is shared stay.

## More Information

Sources:
* [TECH_STACK.md §8 no. 15, 25](../en/TECH_STACK.md)
* [ARCHITECTURE.md §3, §6.2](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0008 Post-quantum hybrid TLS and signatures with aws-lc-rs; ADR-0010 Linux client with privilege-separated enforcer and remote bouncer.
