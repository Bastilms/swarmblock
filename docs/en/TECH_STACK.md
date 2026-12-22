English | [Deutsch](../de/TECH_STACK.md)

# swarmblock – Tech Stack and Architecture

Status: concept / target picture; implementation status see [STATUS.md](STATUS.md). Implementation language: Rust. License: dual license Apache-2.0 / MIT.
Decisions: see section 8 (as of 2026-12-18). Crate versions are not fixed; the Rust crates named here were checked for existence against the crates.io API on 2026-12-18, and the npm packages of the web panel against the npm registry (see section 10).

Scope of the first version: client, master (small and large), peering, community master, remote bouncer and web panel.

---

## 1. Architecture overview

### 1.1 Terms

| Term | Meaning |
|---|---|
| **Client** (`swarmblockd`) | Daemon on a host (Linux only). Reads logs, produces signals, blocks immediately and locally on clear local attacks (short TTL, only on itself), and enforces blocklists locally (nftables, iptables/ipset, ufw). |
| **Zone** | Logical group of clients of one master (e.g. per customer/site) with its own policy, its own quorum and its own allowlist. A master manages one or more zones (default: one). Unit for diversity and threshold logic. |
| **Master** (`swarmblock-master`) | Receives signals from its zones, evaluates them, produces decisions and distributes them to the clients of the respective zone and to peers. |
| **Peer** | Another master with which a bilateral trust relationship exists (mutual pinning of certificate and hybrid key, 5.11). |
| **Community master** | Master with a global role: aggregates signals from many sub-masters and distributes a consensus blocklist (as proposals) downward. Technically the same binary with a different role/policy. Federated: several equal community masters from different operators peer with each other; there is no central operator. |
| **Sub-master** | Normal master that is connected to a community master. |
| **Access master** | Vouched sub-master (same binary) with the role `access` enabled, which accepts signals from small setups (a master with one to a few hosts), for operators without their own community master or without their own community membership. Small setups register via self-service with login (one account = one operator identity, `account_id`) and are treated there like clients of a zone; towards the community, the access master only reports after its own diversity quorum, using the `operator_id` of its operator (no additional vote; 2.12, 5.4, 5.8). Every vouched community participant may additionally offer one. |
| **Remote bouncer** (`swarmblock-bouncer`) | Separate binary (same Rust codebase) that supplies appliances, WAFs and proxies with the blocklist via their respective APIs. Reads only from the master (its own mTLS identity with role `bouncer`) and cannot send signals. |
| **Bouncer agent** | Small, read-only helper service on target hosts without a remote API (BSD pf, Windows firewall). Pulls the blocklist from the remote bouncer and enforces it locally (2.10). Single binary for FreeBSD and Windows; the client daemon remains Linux-only. |
| **Send/receive mode** | Configurable separately per peer and community connection: sending (`send_enabled`) yes/no; receiving (`receive_mode`) as `apply`, `observe` or `none` (5.7, 6.4). "Share-only" (contribute own blocks, do not apply foreign lists) is only a preset: sending = yes, receiving = `none` or `observe`. Not to be confused with `action = observe` (canary, 6.2). |
| **Dry run** | Read-only mode for introduction and testing, configurable per client or bouncer (`dry_run`, set locally or on the master; the master switch per bouncer only for remote bouncers registered on the master), per zone and per master (affects all zones, clients and bouncers of this master); the effective value is the OR of these four sources. Optionally time-limited, optionally with a maximum duration without extension. Evaluation, signals, decisions and distribution run normally; no new blocks are set (removals continue, existing blocks expire via TTL); blocks are only logged as "would block" (5.5). |
| **Web panel** (optional) | Separate React front end (static files) for administration and statistics. Communicates exclusively with the master's REST admin API; the master works fully without the panel. |

### 1.2 Hierarchy

```
                        +---------------------------+
                        |   Community master (n)    |   <- federated: equal
                        |   (role: community)       |      community masters peer with each other
                        +------+------------+-------+
              Signals up   ^    | Consensus- ^  ^  Signals up
              (signed)     |    v proposals  |  |
                   +-------+----+--+      +--+--+--------+
                   |  Master A     |<---->|  Master B    |   <- peer exchange (mTLS, gRPC)
                   |  (Sub-master) | Peer |  (Sub-master)|      signed, weighted
                   +--+---+----+---+      +----+---------+
 +-----------+ REST   |   |    |  Blocklist     ^
 | Web panel |--------+   |    |  (read only)   |
 | (optional)|            |    v                |
 +-----------+            |  +-----------+      |
                          |  | Remote-   |--> OPNsense / pfSense / WAF / Proxy
         Signals up   ^   |  | Bouncer   |      (via their API)
         (push)       |   |  +-----------+      |
              +-------+--+ +--+-------+    +----+-----+
              | Client 1 | | Client N |    | Client X |
              +----------+ +----------+    +----------+
              \_______ Zone A _______/     \__ Zone B __/
                 (one master can manage several zones)
```

Small setups alternatively join via an access master (self-service, no own community membership):

```
 +-----------------+  Signals up (signed)       +----------------------+
 | Small master    |--------------------------->|  Access master       |
 | (1 to a few     |<---------------------------|  (sub-master with    |
 |  hosts)         |  proposals (receive_mode)  |   role: access)      |
 +-----------------+                            +----------+-----------+
                                                           |  own quorum, then report
                                                           v  with own operator_id
                                                 Community master (like every sub-master)
```

### 1.3 Data flows

| Flow | Direction | Transport | Content |
|---|---|---|---|
| Signal push | Client → Master | gRPC unary/client-streaming, mTLS | signed, batched signals (observations from logs) |
| Blocklist pull/stream | Master → Client | gRPC server-streaming, mTLS | Snapshot + deltas (add/remove) with monotonic version cursor (per zone) |
| Blocklist retrieval, remote bouncer | Remote bouncer ← Master | gRPC server-streaming, mTLS (own identity, role `bouncer`, read only) | Snapshot + deltas of the zone; the bouncer transfers them via the respective API to the target system |
| Peer exchange | Master ↔ Master | gRPC bidirectional/streaming, mTLS (pinned certificates, X25519MLKEM768, hybrid channel binding) + hybrid signatures (Ed25519 + ML-DSA-65) | aggregated signals/decisions with proof of origin (data scope: section 5.10). Per peer separately: sending only with `send_enabled`; incoming decisions per `receive_mode` (`apply`: input for own evaluation, `observe`: only stored/visible, `none`: not subscribed; 5.7) |
| Community upstream | Sub-master → Community | as peer exchange | IP, scenario, time, aggregate evidence; sender only as master/`operator_id` key (section 5.10). Only with `send_enabled = true` of the connection; independent of `receive_mode` |
| Small-setup upstream | Small master → Access master | as peer exchange (mTLS, X25519MLKEM768, hybrid channel binding, hybrid signatures) | signals/aggregates of the small master; the access master treats it like a client of a zone (2.12). Only with `send_enabled = true`; data scope as 5.10 |
| Small-setup downstream | Access master → Small master | gRPC server-streaming | community proposals passed through by the access master (proposals only), together with the unchanged, hybrid-signed key directory of the community master; the small master checks them itself against the directory and origin signatures (2.12, 5.2). Subscribed only with `receive_mode` `apply` or `observe`; with `none` it is omitted |
| Community downstream | Community → Sub-master | gRPC server-streaming | Consensus decisions (proposals only, no obligation). Subscribed only with `receive_mode` `apply` or `observe`; with `none` the downstream is omitted (sending is not affected by this) |
| Blocklist pull (bouncer agent, reverse proxies) | Bouncer agent / reverse proxy ← Remote bouncer | HTTPS (read only), authenticated (2.10) | Current blocklist of the zone for targets without a remote API; snapshots/deltas unchanged, with the hybrid master signature (section 3), which the bouncer agent and proxy plugins check themselves; in the remote bouncer's dry run the endpoint delivers no new block entries (2.10) |
| Admin | Operator → Master | REST (HTTPS) + OpenAPI | Allowlists, overrides, policies, zones, peers, client approval, statistics, status |
| Web panel → Master (REST) | Web panel (browser) → Master | REST (HTTPS), same admin API as CLI/curl; preferably same origin via reverse proxy | administration and statistics; server-side aggregated data, rights by role (section 5.9) |
| Access portal | Browser (public, unauthenticated until login) → Access master | HTTPS, own listener, only with role `access`; separate from admin API and data path | registration (OIDC login or e-mail confirmation), login, issuing of the enrollment token, self-service for one's own account (view/revoke keys, invalidate tokens, delete account); no admin functions (2.12) |

All mTLS links in this table run exclusively with the hybrid key-exchange group X25519MLKEM768 and a hybrid channel binding (section 5.11); "signed" means hybrid everywhere (Ed25519 + ML-DSA-65; both partial signatures must be valid).

Basic principles:
1. **Clients report observations, not verdicts – the master decides over zone and peers.** The only exception is the local immediate block: for clear local attacks (scenario-driven) the client blocks immediately with a short TTL, only on itself, and reports to the master in parallel; "clear" is defined in 5.5. Local blocks are never passed on directly to other clients or peers. The never-block set and the allowlist also apply to local blocks.
2. **Each layer decides for itself** (local decision authority): foreign decisions are inputs, not commands.
3. **No single point of trust:** signals are (hybrid) signed and carry their chain of origin.
4. **Post-quantum hybrid:** key exchange (X25519MLKEM768), channel binding and all signatures at application level (Ed25519 + ML-DSA-65) are hybrid; an attacker must break both the classical and the post-quantum method in each case. Own paths strictly without classical fallback (details and limits: 5.11). Only exception: at the pull endpoint, reverse proxies/providers authenticate with a token without hybrid channel binding (no registered hybrid key); the PQ key exchange X25519MLKEM768 remains mandatory there; list integrity is secured by the master signature (5.11).

---

## 2. Tech stack per component

### 2.1 Shared crates (workspace `swarmblock-*`)

| Purpose | Crate / technology | Reason |
|---|---|---|
| Async runtime | `tokio` | De facto standard; required by tonic/axum/sqlx. |
| Serialization (config, admin API) | `serde`, `serde_json`, `toml` | Standard, broad ecosystem support. |
| Wire format | `prost` (Protobuf) | Compact, versionable (additive fields), fits gRPC. |
| Errors | `thiserror` (libraries), `anyhow` (binaries) | Convention. |
| IP/CIDR types | `ipnet` (+ `std::net`) | Established, prefix operations, aggregation (`IpNet::aggregate`). |
| IP sets/radix | `iprange` | Efficient allowlist/blocklist sets with prefix merging. |
| Crypto (TLS provider, key exchange, signatures) | `aws-lc-rs` (ML-KEM for X25519MLKEM768, ML-DSA-65, Ed25519) | One library for everything; hybrid signatures (Ed25519 + ML-DSA-65, both must verify) for signal/decision/hop signatures. ML-DSA-65 via the stable module `aws_lc_rs::signature` (checked from `aws-lc-rs` 1.20 on); no `unstable` feature needed. Pin the version and check on updates. Brings a C/ASM dependency (2.8). |
| Hashing | `blake3` (256 bit) | Fast; for dedup keys, Merkle/cursor checksums. |
| TLS | `rustls` 0.23 with provider `aws-lc-rs` (+ `rustls-pki-types` incl. PEM parsing) | mTLS-capable, TLS 1.3 only, single key-exchange group X25519MLKEM768 (5.11). The TLS layer itself is memory-safe Rust, but the crypto provider `aws-lc-rs` is a C/ASM dependency (2.8). `rustls-pemfile` is not used (its function has been absorbed into `rustls-pki-types`). |
| Config | `figment` (TOML + env override) | Layering of file/env, fits containers. |
| CLI | `clap` (derive) | Standard. |
| Async traits (dyn-compatible) | `async-trait` | Needed for `dyn DecisionStore`/`dyn DecisionBus`; native async fn in traits is not dyn-compatible. |
| Time | `time` | TTLs, windows, decay. |
| Logging | `tracing`, `tracing-subscriber` | Structured, async-capable. |
| Lock-free config swaps | `arc-swap` | Hot reload of allowlists/policies without locks on the hot path. |

Shared crates in the workspace (internal split):

| Workspace crate | Content |
|---|---|
| `swarmblock-proto` | `.proto` files, generated code (tonic-build/prost-build) |
| `swarmblock-core` | Data model, signatures, scoring primitives, allowlist logic |
| `swarmblock-client` | Daemon logic |
| `swarmblock-master` | Master logic incl. storage/bus traits and implementations (feature-gated) |
| `swarmblock-cli` | Administration CLI (`swarmblockctl`) |
| `swarmblock-bouncer` | Remote bouncer (own binary, uses `swarmblock-core`/`swarmblock-proto`) |

The web panel is a separate frontend project (React/TypeScript) and not part of the Cargo workspace (see 2.11).

### 2.2 Client daemon

| Task | Crate / technology | Reason |
|---|---|---|
| Platform | The client daemon runs only on Linux. Appliances, WAFs and proxies are served by the remote bouncer (2.10); for FreeBSD and Windows only the bouncer agent exists (2.10). | Local enforcement is limited to nftables, iptables/ipset and ufw. |
| Log tailing (files) | `notify` (inotify) + own offset tracker (rotation, truncation, offset persistence) | `notify` is established; the own tracker keeps offsets across rotation and restarts. |
| Journald source | Subprocess `journalctl -o json --follow` | Many services log only to the journal; the subprocess is started without a shell and with fixed arguments. |
| Container logs | Docker: `bollard` only in a separate, minimally privileged log-reading process with socket access, which passes only log streams to the parser via local IPC (alternatively: reading the log files of the Docker log driver with permission checks); the unprivileged parser has no Docker socket access. Kubernetes: `kube` with its own ServiceAccount and minimal RBAC (only `get`/`list`/`watch` on `pods` and `pods/log` in the configured namespaces). | Logs from containers/pods as a source. The Docker socket is root-equivalent and must not be in the parser process (privilege separation, see below). |
| Syslog reception | TCP only from configured sender IPs (allowlist); recommended: TLS (RFC 5425) with the sender's client certificate; parsing with `syslog_loose`. Without TLS, syslog counts as a source with reduced trust: no local immediate block, signals only with reduced weight (configurable). Ingest rate limit per sender. | UDP syslog is not supported (source IPs can be forged, see 5.1). Messages from unlisted senders are discarded. The IP allowlist over TCP does not authenticate securely against network proximity (ARP spoofing, relays). |
| Parsing | `regex` + own scenario definitions (YAML/TOML) via `serde` | Scenarios as data, not code; `regex` runs in linear time (no ReDoS). Scenarios are checked before loading against a hybrid signature (Ed25519 + ML-DSA-65) with a pinned hybrid key (independent of the distribution path); size limit for compiled regex via `regex::RegexBuilder::size_limit` (prevents oversized automata during compilation). |
| Event window/leaky bucket | `governor` (GCRA) or own sliding-window structure | Per-IP counters with expiry; `governor` is proven. |
| In-memory caches | `moka` | TTL/TinyLFU cache for dedup and allowlist hits. |
| Enforcement (enforcer) | Trait `Enforcer` with implementations for nftables, iptables/ipset (legacy) and ufw. nftables: `rustables` (netlink, native Rust) with fallback `nftables` crate (JSON via `nft` binary). iptables/ipset and ufw: invocation of the respective binaries without a shell. Decisions are parsed into typed `IpNet` values before enforcement; no unvalidated strings are passed to binaries. | Sets with timeouts and intervals in nftables are efficient for large lists. Built-in enforcer instead of separate processes on the host. On hosts with Docker, the enforcer additionally sets blocks in `DOCKER-USER` (iptables) or in the corresponding nftables forward hook, so that published container ports are covered (their traffic runs via `FORWARD`, not `INPUT`). The rules only affect incoming connections (incoming to the host and to published container ports); the channel to the master always stays open (the never-block set is evaluated before the blocklist). Where the backend has no native TTL, the enforcer removes entries itself on expiry. |
| Local immediate block | For clear local attacks (definition: 5.5) the client blocks immediately via the `Enforcer` with a short TTL and reports the signal to the master in parallel. The block applies only on this host and is never passed on to other clients/peers. The never-block set and allowlist are applied here too; allow overrides from the master and allowlist changes remove existing local immediate blocks at once. | Protection without waiting for the master quorum, without touching the master's decision authority for zone and peers. |
| Dry run | If dry run is set locally on the client, per master for this client, for the client's zone, or globally on the master (effective is the OR of all four), the enforcer sets no new blocks, including no local immediate blocks; removals (allow overrides, allowlist changes, TTL expiry) it continues to perform. Blocks already set when entering dry run remain and expire via TTL. Signature, zone, version and `valid_until` checks, the never-block set, the allowlist, prefix limits (2.2 privilege separation) and caps are fully evaluated. Every block that would have been set, and every rejected entry, is logged as "would block" or "would be rejected" respectively (2.7). When leaving dry run (also through expiry of a time limit, see below), the enforcer takes over the current, validly signed snapshot as an initial reconciliation: hard caps and prefix/overlap checks continue to apply; the rate limit (privilege separation, point 5) does not apply to a signed master snapshot during initial reconciliation (it protects against individual inputs from the parser); entries above the cap are handled according to the eviction rule (5.5). The same applies to restart and initial synchronization. Local immediate blocks from the dry-run period are not set retroactively. The master's dry-run state (global, for the zone and for this client) applies only if it is part of the validly hybrid-signed control information or blocklist data bound to the `client_id` (section 3); unsigned or invalid values are ignored, and the client remains in the last valid state. The local client switch `dry_run` is configuration that only root or the privileged enforcer process can change (not the unprivileged parser/network process); every change, local or via the master, is logged. The source of the effective dry run (local / master client switch / master zone / master global) is shown in the status. Time limit: when switching on, an expiry time can be set (locally or as part of the signed control information); without a deadline the dry run applies indefinitely with a periodic alarm; optionally a configurable maximum duration without extension limits it (default: off). The expiry time is not checked against wall-clock time alone, but against a monotonic local time source from receipt, or against the signed master time of the control information. After the deadline has passed, enforcement resumes (initial reconciliation as on leaving); if no valid current snapshot is then available (`valid_until` expired, master unreachable), the enforcer enforces the last validly signed state (only entries whose own TTL has not yet expired), until a new valid snapshot arrives, and raises an alarm. If, by contrast, only `valid_until` of the signed dry-run information expires and the master is unreachable, the client stays in dry run (no uncontrolled switch to live enforcement) and raises an alarm (also to master-wide `admin`/operators, 2.7); only the deliberately set time limit or maximum duration ends dry run. Every switch into dry run generates, in addition to the audit entry, an alarm and a metric; while dry run is active, the alarm is repeated periodically (2.7). | Problems during introduction (false matches, allowlist gaps, overly broad prefixes) become visible without blocking connections. |
| Privilege separation | Parser/network run as an unprivileged process; only a small enforcer process holds `CAP_NET_ADMIN` and accepts exclusively typed IP/CIDR values via local IPC (Unix socket). The enforcer process itself holds the never-block set and the allowlist and, independently of the caller, enforces before every entry: (1) maximum prefix width (default IPv4 /24, IPv6 /64, configurable narrower, never wider than the prefix aggregation in 5.5 allows, except manual admin blocks: the exception applies only to an entry with `override_class = admin_wide` and `audit_id` (6.2) that is part of the hybrid-signed master blocklist data; the enforcer process checks the master signature of this entry **itself**, there is no IPC flag, and the parser only passes the signed entry through unchanged. Absolute floor also for admin blocks: default IPv4 /16, IPv6 /32, configurable only narrower; wider values including `0.0.0.0/0`, `::/0` are always rejected. Wide blocks (wider than /24 or /64) require a TTL (mandatory, with a configurable cap) and count against a configurable cap on the number of wide blocks); (2) local immediate blocks only as a single address (IPv4 /32, IPv6 /128 or /64 according to the scenario); (3) for every entry that **overlaps** the never-block set or allowlist (overlap check, not just equality), the enforcer cuts out the gap: it splits the prefix and blocks all sub-prefixes except the protected addresses; the sub-prefixes count against the caps (5.5, point 5), and splits/rejections are reported to the master as metrics/status; (4) TTL cap; (5) rate and volume limit per time unit (not for the initial reconciliation of a validly signed master snapshot, see dry run). | Errors in parser/network code do not lead to root privileges; a compromised parser can neither pass formally valid wide CIDRs (not even by faking the admin exception) nor networks containing master, gateway or DNS addresses. |
| API client | `tonic` (channel) + `rustls` | mTLS (X25519MLKEM768, hybrid channel binding, 5.11), automatic reconnect, streaming. Received snapshots/deltas of the blocklist are checked against the pinned hybrid master key before being handed to the enforcer (signature, zone, version, `valid_until`; section 3, signature of the blocklist). |
| Local state | `sqlx` (SQLite) (outbox + blocklist cursor) | Signals survive restarts/master outages (outbox pattern). |
| Certificate management | `rcgen` with backend `aws_lc_rs` (CSR/key generation, classical Ed25519 certificate), generation of the hybrid key pair (Ed25519 + ML-DSA-65) with `aws-lc-rs`, enrollment token flow | Keys are created on the client and never leave it; the hybrid public key is registered at enrollment (5.2). The hybrid master key is pinned via the fingerprint from the enrollment token; rotation only via key rollover (5.2). |
| Self-protection | Automatically derived "never-block" set via `if-addrs` and system configuration: own interface IPs, default gateway, configured DNS resolvers, endpoints of the own master. Derived at startup and on changes; always applied during enforcement, independently of received decisions. | The client must never block itself, its own master or critical network infrastructure. |

### 2.3 Master

| Task | Crate / technology | Reason |
|---|---|---|
| gRPC server (client/bouncer/peer API) | `tonic` | Streaming, Protobuf, mTLS, interceptors for AuthN/rate limit. |
| gRPC health | `tonic-health` | Standard health protocol for load balancers/Kubernetes. |
| REST admin API | `axum` (+ `tower`, `tower-http`) | Built on tokio/hyper, same middleware layer as tonic (`tower`). |
| OpenAPI | `utoipa` | Generated admin API documentation. |
| AuthN admin (humans) | Local users (password + TOTP) for small setups; passwords with `argon2` (Argon2id), TOTP with `totp-rs`. Optional OIDC via `openidconnect` (authorization code + PKCE). Browser sessions via cookies `HttpOnly`, `Secure`, `SameSite=Strict` plus CSRF protection. | Details in 5.9. |
| AuthN admin (CLI/scripts) | API token (random tokens with ≥ 256 bits of randomness, stored as `blake3` hash, constant-time comparison), bound to role and scope, with expiry date | CLI uses API tokens. |
| AuthZ admin | Role model `viewer` / `operator` / `admin`, each role bound to a scope (one zone, e.g. `operator@zone-a`, or master-wide); server-side check in every endpoint, statistics endpoints filter by scope | Details in 5.9. |
| Zone management | One master manages several zones; policy, quorum and allowlist per zone; default: one zone. | Tenant separation (e.g. per customer/site). |
| Client approval | New clients are `pending` after enrollment; approval (`active`), suspension (`suspended`) and removal by `operator`/`admin` of the respective zone (or master-wide) via CLI, REST API or web panel. | See 5.2. |
| Dry run | Switch `dry_run` per master (applies to all zones, clients and bouncers of this master), per zone and per client or bouncer; client/bouncer switches (bouncer only for remote bouncers registered on the master; bouncer agents and pull consumers have no master switch) and zone switches can be set on the master by an authorized `admin` (zone switch: `admin` of the zone or master-wide) (in addition to the local switch on the host, 2.2, 2.10). When switching on, an expiry time can be set (part of the signed control information, checked against monotonic time or signed master time, 2.2); without a deadline it is unlimited, optionally with a configurable maximum duration without extension (default: off). Evaluation, decisions and distribution to clients (and peers/community according to `send_enabled`) continue unchanged; the master shares the global state, the zone switch and the client/bouncer switch with clients and registered remote bouncers only as hybrid-signed control information bound to the `client_id` or bouncer ID (same signature, `version`, `valid_until`, rollback protection; section 3), so that they set no new blocks (2.2, 2.10). Signals and decisions from dry-run setups are passed on normally to peers/community and count in full; dry run affects only local enforcement. Switching into or out of dry run only by `admin`, logged in the audit log; every switch into dry run additionally triggers an alarm and a metric; while dry run is active, the alarm is repeated periodically, in each case also to master-wide `admin`/operators (2.7, 5.9); status per client/master permanently visible in CLI, REST API, web panel and metrics (5.9). | Introduction without operational risk; the OR combination prevents a client or bouncer from running live despite master or zone dry run. |
| Statistics | Server-side aggregation (periodically condensed tables) into IPs (top IPs, history, scenarios, active decisions) and sources (per client, zone, peer, community source); provided via REST statistics endpoints. | Aggregation not in the browser; web panel and CLI use the same endpoints. |
| Rate limiting | `governor` (keyed, per client ID/peer ID/IP) | Prevents flooding by compromised/malicious participants. |
| Scoring engine | own code in `swarmblock-core` | Domain-specific, see section 5. |
| Hot-path caches | `moka` | Allowlist/trust lookups, decision cache. |
| Background jobs | `tokio` tasks + `tokio-cron-scheduler` or own ticker | Decay, TTL expiry, compaction. |
| Certificates | Own internal CA per master (`rcgen`) for its clients and bouncers; rotation via enrollment API. Certificates remain classical (Ed25519, `rcgen`), since no Rust crate supports hybrid X.509 certificates; the PQ protection of authentication is provided by the hybrid channel binding (5.11). Master-to-master via pinned certificate and pinned hybrid key (peer pinning); no shared root CA. | Short-lived client certificates (e.g. 24 h to 7 d). Immediate revocation: the master maintains a revocation list (certificate serial numbers and hybrid public keys (Ed25519 + ML-DSA-65) of revoked or removed clients/bouncers/peers, as well as revoked pull tokens as token hashes), which is checked at every connection setup and every signature check; on revocation or status `suspended`, the master actively terminates the affected party's running streams, not only at the next connection setup; revocation is propagated to peers as a hybrid-signed message; the revocation list is additionally distributed to the remote bouncer, which checks the pull tokens at its pull endpoint (2.10). Non-renewal remains as an additional mechanism. Renewal: `ClientService.Renew` on the strict-mTLS listener (identity from the still-valid certificate, new TLS key, proof with hybrid key and TLS exporter, context `swarmblock-renew-v1`); the master server certificate is automatically re-issued with the same CA before expiry and reloaded without restart; the CA (10 years) is monitored, its rotation is not automated. |
| ASN assignment (diversity, trust) | `maxminddb` (GeoLite2-ASN database) | On every master for the subnet/ASN check of client confirmations (5.4) and for the ASN bonus (5.8); same crate, details and license/update notes in 2.4. |
| CA and signing keys | CA keys and master signing keys are kept separate from the server's TLS key behind an abstract key store (trait `KeyStore`, decision no. 25). Default: encrypted file (256-bit symmetric encryption, PQ-sufficient) with strict file permissions (small setup); the master signing identity is a hybrid key pair (Ed25519 + ML-DSA-65); optionally connection to a secret manager or PKCS#11 (HSM/TPM) for large/community operation, PKCS#11 via `cryptoki`. Documented rotation procedure. | Compromise of the server TLS key must not lead to compromise of the CA or the signing identity. |

### 2.4 Community master

Same binary and same crates as the master. Operation is federated: several equal community masters from different operators peer with each other; there is no central operator. In addition:

| Task | Crate / technology | Reason |
|---|---|---|
| Consensus/quorum logic | own code (counter per IP over independent sub-masters/ASNs) | No distributed consensus algorithm needed; it is aggregation, not state replication. |
| ASN/geo assignment (independence) | `maxminddb` (GeoLite2-ASN database) | Additional signal for diversity (confirmations from different ASNs increase the weight, capped per vote, configurable; ASNs count only if the receiver derives them itself from the connection IP or verified origin data, never from self-declaration), **not** a mandatory and not a sole independence criterion (ASNs are easy to spread with cloud VMs; `operator_id` is decisive). Observe the DB license terms. Database updates only with checksum verification (download best effort, 5.11); license key as a secret (not in config files in the repo). |
| Tenant/peer management | Table `peers` with trust level | Admission of new sub-masters at community level by vouching from an existing participant and approval by the community operator, who assigns the peer its `operator_id`; start with low trust. Small setups without their own membership instead participate via an access master (2.12). |
| Key directory | Hybrid-signed directory (master signature of the community master) of the hybrid public keys (Ed25519 + ML-DSA-65) of all admitted sub-masters, incl. `operator_id`, status and key rollover history; distributed to sub-masters and peers. Origin signatures of non-adjacent masters are checked against this directory (5.2); in federation, the directory of the respective admitting community master applies, obtained via the pinned community peers. Small masters receive it unchanged via the access master (2.12). Unknown origins are discarded. | Pinning is only bilateral; without a directory, the key of a remote origin master could not be verified. |
| Publication (optional) | static, hybrid-signed snapshots (Protobuf/JSON) over HTTP; receivers accept only snapshots with `version` ≥ the last accepted version and a still-valid `valid_until` (rollback protection, section 3) | For sub-masters with limited connectivity; pull instead of stream. |

### 2.5 Persistence

| Mode | Technology | Reason |
|---|---|---|
| Small | SQLite via `sqlx` (feature `sqlite`), WAL mode | Embedded, zero operating overhead, one binary. |
| Large | PostgreSQL via `sqlx` (feature `postgres`) | Replication, partitioning, operational experience. |
| Migrations | `sqlx migrate` (separate set per backend) | One toolchain for both backends. |
| Counters/rate limits (large) | Valkey via `redis` | Shared counters, dedup sets and rate-limit state across instances. |
| Statistics tables | Periodically condensed tables in SQLite/PostgreSQL | Basis of the statistics endpoints (2.3). |
| Time series/archive | optional partitioning in PostgreSQL (by time) | Old signals are discarded or aggregated, not kept forever; retention periods configurable (5.10). |

Note: `sqlx` uses queries checked at compile time per backend; for two backends, a shared query layer (trait) with one implementation each is simpler than an ORM. An ORM is deliberately not used.

PQ note: `sqlx` (PostgreSQL) and `redis` (Valkey) connect client-side via `rustls` and offer only X25519MLKEM768; PostgreSQL and Valkey must therefore be built against OpenSSL ≥ 3.5 and configured with X25519MLKEM768 (5.11).

### 2.6 Messaging (fan-out)

| Mode | Technology | Reason |
|---|---|---|
| Small | In-process (`tokio::sync::broadcast`) | No external dependency. |
| Large | NATS JetStream via `async-nats` | Persistent streams with consumer cursors; natural mapping of "delta from version X". |

Both modes sit behind the same `DecisionBus` trait. In the large setup, Valkey serves exclusively as a KV store (2.5), not as the bus.

PQ note: `async-nats` connects via `rustls` and offers only X25519MLKEM768; the NATS server must be built with Go ≥ 1.24 (5.11).

### 2.7 Observability

| Task | Crate / technology | Reason |
|---|---|---|
| Logs | `tracing` + `tracing-subscriber` (JSON format) | Structured logs, correlation per span. |
| Traces | `tracing-opentelemetry`, `opentelemetry`, `opentelemetry-otlp` | OTLP export; tonic interceptors propagate trace context. |
| Metrics | `metrics` + `metrics-exporter-prometheus` | Lightweight; `/metrics` endpoint on its own listener, by default only on loopback/management network like the admin API (section 3), optionally with authentication (mTLS or token). No IP addresses as metric labels, only counters per client/zone/reason; dry-run status and rejection counters do not belong in an openly reachable network. |
| Metric/alarm "dry run active" | Metric for the effective dry-run status per client, bouncer, zone and master (permanent, also visible in the web panel), and alarm on every switch into dry run (client, bouncer, zone or master), in addition to the audit entry; while a dry run is active, the alarm is repeated periodically (interval configurable). Additional alarm if `valid_until` of the signed dry-run information expires and the master is unreachable (client/bouncer remains in dry run). Both alarms always also go to master-wide `admin`/operators, not only to the zone (5.9); this way a zone dry run cannot go unnoticed by the operators for long. | An unexpected silent switch-off of enforcement is noticed even with a long-running dry run. |
| Metric "would block" | Counter (`metrics`) for blocks that would have been set in dry run, and for entries rejected in dry run (never-block, allowlist, prefix limits, caps), per client/bouncer/zone/master; additionally log entries (`tracing`) and statistics in the web panel (2.11). | Detect problems during introduction early. |
| Metric "bouncer out of sync" | Metric and alarm if the remote bouncer or bouncer agent cannot reconcile the state of the target with the current blocklist, or expired entries were not removed (2.10); additionally an alarm when the target's limit overflows. | Detect early a failure of cleanup in targets without native TTL. |
| Audit log | own table `audit_events` (append-only) | Traceability of overrides, allowlist changes, peer changes. |
| Dashboards | Grafana (configuration as files in the repo) for metrics | Standard tool; statistics on IPs and sources are provided by the optional web panel (2.11). |

### 2.8 Deployment

| Task | Technology | Reason |
|---|---|---|
| Artifacts | statically linked binaries (`x86_64`/`aarch64`-musl) via `cargo-zigbuild` or `cross`; `aws-lc-rs` brings a C/ASM dependency (C compiler and CMake in the build); musl builds via `cargo-zigbuild` remain possible | One binary per role (client, master, remote bouncer, bouncer agent), simple installation. The bouncer agent is additionally built for FreeBSD and Windows; there it is the only binary (client daemon and master: Linux only, or server platforms as before). |
| Signed releases and updates | Release artifacts and checksums for all platforms are signed; on Windows additionally with a code signature of the binary. Bouncer agent updates only via signed packages that are checked before installation. No fixed choice of specific tools. | The bouncer agent runs with elevated rights on the target host; tampered binaries or updates must not be installable. |
| Container | OCI images (distroless/scratch), build with Docker/Podman | Standard. |
| Packages | `.deb`/`.rpm` via `cargo-deb`, `cargo-generate-rpm`; systemd unit with hardening directives (`NoNewPrivileges`, `ProtectSystem=strict`, `CapabilityBoundingSet` limited to what is needed, `SystemCallFilter`) | The client mostly runs on bare metal/VMs. Requirement of 2026-12-21: the client daemon must be installable as a package. The pipeline runs on Woodpecker for now; GitHub Actions may follow later. |
| Cluster | Helm chart/Kustomize for large setup | Master as a Deployment (stateless), PostgreSQL/NATS external or via operator. |
| Load balancer | L4 LB with TCP passthrough (Envoy, HAProxy, cloud NLB); L7 permitted only for the admin API | For the client, bouncer and peer data path **L4 passthrough is mandatory**, so that the client certificate is checked at the master; TLS termination at the LB is not supported for the data path. |
| Web panel | Static files (Vite build), own deployment on any web server/reverse proxy | Preferably the same origin as the admin API (2.11). |

### 2.9 Testing / CI

| Task | Technology | Reason |
|---|---|---|
| Unit/integration | `cargo test`, `cargo nextest` | Standard or faster runner. |
| Property tests | `proptest` | Scoring invariants (monotonicity, decay, diversity), CIDR operations. |
| Fuzzing | `cargo-fuzz` | Log parser and Protobuf inputs. |
| Simulation | own test harness: many simulated clients/masters in-process (`tokio` with `tokio::time::pause`) | Test poisoning/Sybil scenarios reproducibly. |
| Load tests | `criterion` (micro), `ghz` (external gRPC load tool) or own load generator for stream fan-out | Measure signal throughput and stream fan-out. |
| DB/bus tests | `testcontainers` (PostgreSQL, NATS, Valkey) | Real backends in CI. |
| Frontend tests | `vitest` (unit), Playwright `@playwright/test` (E2E) | Web panel tests; lint with `eslint` (2.11). |
| Lint/security | `clippy`, `rustfmt`, `cargo-deny` | License/CVE checks of dependencies (advisories included). |
| CI | Woodpecker for the client packages and the container images (`.woodpecker/`); the other pipelines are still GitHub Actions (`.github/workflows/`) | Decision no. 18, ADR-0019. |

### 2.10 Remote bouncer

Separate binary `swarmblock-bouncer` (same Rust codebase, workspace crate `swarmblock-bouncer`).

| Task | Technology | Reason |
|---|---|---|
| Blocklist retrieval | `tonic` (subscribe stream as for the client), mTLS (X25519MLKEM768, hybrid channel binding, 5.11) with its own identity, role `bouncer` | Read only; cannot send signals; zone fixed via enrollment token. |
| Targets with remote API | OPNsense/pfSense (their API), Cloudflare (Cloudflare API), AWS WAF (AWS API). | The remote bouncer supplies the target via its interface. No crates are fixed for these targets. |
| Targets without remote API (pull) | Reverse proxies nginx, Traefik, Envoy: fetch the blocklist themselves from the remote bouncer (via plugin or file/HTTP provider). BSD pf and Windows firewall: a small, read-only bouncer agent on the target host fetches the list from the remote bouncer and enforces it locally (pf table or Windows firewall rule). No SSH push (decision no. 24). | The remote bouncer provides a read-only HTTPS endpoint for this. The bouncer agent is the only binary for FreeBSD and Windows. Plain file/HTTP providers (e.g. nginx/Traefik) cannot check the signature and do not evaluate any dry-run state delivered with the list; in that case the target trusts the remote bouncer, which enforces the dry run itself (see "Dry run (bouncer)"). Recommended: a bouncer agent on the proxy host checks the list and writes the file locally. |
| Security of the pull endpoint | TLS 1.3 only with X25519MLKEM768 (5.11, mandatory, no fallback). Authentication per consumer: bouncer agent via mTLS with hybrid channel binding (registered hybrid key); reverse proxies/providers via token (classical authentication, without channel binding, since there is no hybrid key; 5.11). Pull tokens: ≥ 256 bits of randomness, stored hashed, bound to exactly one zone and configured consumer networks, with an expiry date; creation and revocation by `operator`/`admin`; revocation via the revocation list (2.3), immediately invalid. Read only; bound only to configured networks; rate-limited. | The endpoint only distributes the blocklist and accepts no data. It passes snapshots/deltas through unchanged, including the master signature, and cannot alter them; list integrity therefore does not depend on token authentication but on the end-to-end signature of the master (section 3). |
| Security of the bouncer agent | Before applying, checks the hybrid master signature (Ed25519 + ML-DSA-65, both valid) against the pinned master key, as well as zone, monotonic `version` and `valid_until`; invalid lists are discarded, and the blocks of the last valid state remain active until their own expiry (ADR-0025). The same applies to proxy plugins. Validates entries as typed IP/CIDR, applies the never-block set/allowlist, and passes no unvalidated strings to system tools. Before every write to the target, enforces the same checks itself as the enforcer process (2.2: prefix width incl. admin exception and floor, overlap with never-block set/allowlist with gap cutting, TTL cap, rate/volume limits). | A compromised remote bouncer cannot inject or remove blocks, only withhold lists (until `valid_until`). Same protection rules as for the client enforcer (2.2). |
| Privilege separation, bouncer agent | Analogous to 2.2: network and signature checking run as an unprivileged process; only a small process holds the rights required for `pfctl` or the firewall API and accepts exclusively typed IP/CIDR values via local IPC (checks as in 2.2). FreeBSD: own user, rights limited to the own pf table. Windows: operation as a service with a restricted service account, as far as the firewall API allows. | Errors in network or parser code do not lead to administrative rights on the target host. |
| Never-block set and allowlist (bouncer agent) | The never-block set is derived locally and automatically, as for the client (2.2 self-protection): own interface IPs, default gateway, DNS resolver, endpoint of the remote bouncer. For remote bouncers (Cloudflare, AWS WAF, OPNsense/pfSense), the never-block set consists of the master allowlist (global and zonal) plus configured operator addresses (admin networks, master endpoints, own egress addresses). The allowlist comes from the master as part of the signed data (same hybrid signature as the blocklist) and is additionally configurable locally. Both are always applied when writing to the target. | The agent only fetches the blocklist, but needs the same protective sets as the client; the allowlist is thereby tamper-proof, and the local derivation prevents self-lockout. |
| Cap in the target (bouncer agent) | Configurable cap on entries in the target (pf table, Windows firewall) per "Hard caps" (5.5); when exceeded, eviction by lowest score or shortest remaining TTL, and an alarm (2.7). Windows: grouped rules with address lists instead of one rule per IP. | Prevents self-DoS and performance problems of the Windows firewall with many individual rules. |
| Credentials for the target | As secrets, not in config files in the repo | The bouncer holds API keys of the target systems; these connections are "best effort" (5.11). API credentials with minimal rights (only changing the own IP list/rule group) and, if possible, short lifetime or rotation. Limitation: the transport to external APIs is only best-effort PQ-protected; with classical fallback, the credentials are exposed to "harvest now, decrypt later". Further limitation: targets with remote API (OPNsense/pfSense, Cloudflare, AWS WAF) cannot check the master signature themselves; there the remote bouncer is a trusted component. |
| Validation | Decisions as typed `IpNet` values, checked before being sent to the target; never-block set/allowlist apply here too; before every write to the target, the remote bouncer checks the same limits as the enforcer process (2.2: prefix width, overlap rather than mere equality, TTL cap, rate/volume limits) and explicitly sets the same rules for the following: admin exception only with signed `override_class = admin_wide` plus `audit_id` (checked by the bouncer or bouncer agent itself against the master signature), absolute floor (default /16, /32, only configurable narrower), mandatory TTL and cap for wide blocks, and gap cutting on overlap (split sub-prefixes count against the caps); splits/rejections are reported to the master (metric/status). | Same protection rules as for the client enforcer. |
| Dry run (bouncer) | Dry run also applies to remote bouncers (Cloudflare, AWS WAF, OPNsense) and bouncer agents (FreeBSD/Windows), with the same logic as for clients (2.2, 5.5). Remote bouncers (registered on the master, own certificate): local switch (only root/privileged process), master-signed switch per bouncer (bound to the bouncer ID), zone switch and master-global switch; effective is the OR combination. Bouncer agents and pull consumers (nginx/Traefik/Envoy) have no identity towards the master (they authenticate to the remote bouncer) and have no master switch; bouncer agents know only the local switch. In dry run, the remote bouncer writes nothing new to firewalls/WAFs and reports "would block" (2.7); removals continue, and entries already set expire via TTL. If dry run is effective for a remote bouncer (own switch, zone, global), it delivers no new block entries via its pull endpoint and to connected bouncer agents (only the entries that existed before entering dry run, until their TTL; removals continue); the guarantee is enforced at the remote bouncer, not at the consumer. Time limit (2.2), initial reconciliation on leaving, and behavior when `valid_until` expires (stay in dry run, alarm) as in 2.2. | Introduction without operational risk, also for remote targets; no uncontrolled switch to live enforcement if the master fails. |
| Expiry and cleanup (targets without native TTL) | Every entry written to the target carries its `expires_at` (Cloudflare, AWS WAF, pf table, Windows firewall); remote bouncers and bouncer agents remove expired entries themselves. Own entries are clearly marked (own list/table/rule group); on startup they reconcile the target with the current blocklist and remove orphaned and expired entries. Known limitation: if the bouncer fails without restarting, entries remain until the next cleanup. Monitoring: metric and alarm "bouncer out of sync" (2.7). | Keeps "no permanent blocks" (5.6) also where the target has no native TTL. |
| Size limits of the targets | The limits of the target (e.g. Cloudflare/AWS lists) are configured per target. When reached, entries are evicted according to the hard-cap rule (lowest score or shortest remaining TTL, 5.5) and an alarm is raised; existing allow/never-block rules are never overwritten. | Overflow leads to defined behavior instead of API errors or random loss. |

### 2.11 Web panel (optional)

Separate frontend, not part of the master binary; own deployment (static files on any web server/reverse proxy). The master works fully without the panel; everything in the panel is also available via REST API and CLI.

| Task | Technology | Reason |
|---|---|---|
| UI framework | React + TypeScript | Established, typed client. |
| Build | Vite | Produces static files. |
| Data fetching | `@tanstack/react-query` | Caching/refetch for API data. |
| Routing | `react-router` | Page structure of the panel. |
| Charts | `recharts` (alternatively `echarts`) | Trends and top lists of the statistics. |
| API client | `openapi-typescript` + `openapi-fetch` | Generates the TypeScript client from the OpenAPI specification of the master (`utoipa`). |
| Tests | `vitest`, Playwright (`@playwright/test`) | Unit and E2E tests, respectively. |
| Lint | `eslint` | Standard. |

| Function | Description |
|---|---|
| Policies/options | Set per zone. |
| Connections | Create, change and remove peer and community connections. Send/receive mode configurable per connection (`send_enabled`, `receive_mode` = `apply`/`observe`/`none`, 5.7). |
| Clients | Approval (`pending` → `active`) and suspension (`suspended`). |
| Dry run | Show status (`dry_run`, effective, source: local / master client or bouncer switch / master zone / master global, optionally expiry time) per client, bouncer, zone and master (consumers that receive the dry run only via the upstream remote bouncer are marked), and switch master, zone or client/bouncer switches on the master, optionally with an expiry time (only `admin`; zone switch: `admin` of the zone or master-wide; audit log); the same functions via REST API and CLI. |
| Dry-run statistics | "Would block" and "would be rejected" per client, bouncer, zone and master: count, top IPs, rejection reason (never-block, allowlist, prefix limit, cap). Rejection reasons with concrete IPs (in particular never-block/allowlist) only from role `operator`; `viewer` sees only aggregated counters (5.9). |
| Manage access accounts | Only on the access master (role `access`): view, suspend (`suspended`) and remove accounts and their registered master public keys; statistics per account. Access accounts are a master-wide resource: suspension, removal and approval of new registrations only by master-wide `admin`; `viewer`/`operator` see `login_identity` only masked (5.9). Account holders manage their own keys and tokens in the access portal (2.12). The same functions are available via REST API and CLI. |
| Statistics IPs | Top IPs, history, scenarios, active decisions. |
| Statistics sources | Per client, zone, peer, community source: count of signals/decisions, confirmation/false-alarm rate, trust. Decisions received via `receive_mode = observe` are visible (marked as not enforced) and are never distributed. |

Communication: exclusively via the REST admin API; aggregation takes place server-side (2.3), not in the browser. The panel shows only data within the scope of the logged-in role; filtering takes place server-side (5.9). Recommended: panel and API under the same origin via reverse proxy (no CORS); if necessary, CORS with credentials only for explicitly configured origins of the same site (same registrable domain); cross-site operation is not supported (consistent with `SameSite=Strict`, 5.9). The reverse proxy serves the panel with a strict Content-Security-Policy (no inline script, `frame-ancestors 'none'`). The panel renders strings from peers, community and clients (scenario names, peer IDs, `scenarios`) exclusively as text (no `dangerouslySetInnerHTML`); validation takes place server-side (5.9). The rule "admin API by default only on loopback/management network" remains in force. Authentication, roles and sessions: 5.9.

### 2.12 Access master

Same binary and same crates as the master; a normal, vouched sub-master (admission at community level as in 5.4) with the role `access` enabled. Every vouched community participant may additionally offer an access master; this one uses the `operator_id` of the operator (no additional vote). In addition:

| Task | Crate / technology | Reason |
|---|---|---|
| Self-service registration (login) | OIDC login (e.g. GitHub, Google) via `openidconnect` (authorization code + PKCE) or verified e-mail address (one-time, short-lived confirmation link; sent via the operator's mail connection); known disposable e-mail domains are rejected at registration (maintainable, configurable list); e-mail addresses are canonicalized before comparison, domain checking and hashing of the block entry (lowercase, removal of plus suffixes, provider-specific dot rules configurable); with OIDC, only identities with an e-mail address reported as verified by the provider count, and the disposable-domain check also applies to this e-mail; no manual approval | Low entry hurdle for small setups; one account = one operator identity (`account_id`, 6.7); the disposable-domain block makes cheap Sybil accounts harder without excluding real users. |
| Enrollment token | Immediately after login, a token (high entropy, single use, short-lived, bound to the account) with the fingerprints of the access-master CA, the hybrid access-master key and the hybrid community-master key (hybrid keys each Ed25519 + ML-DSA-65). Delivered via the web channel protected by login; the small master redeems it via CLI (`swarmblockctl community join --token-file <path>` or token via stdin, never as an argument, so that it does not end up in shell history and the process list) and pins all three fingerprints. The account holder can invalidate open tokens in the portal; the number of open (not yet redeemed) tokens per account is limited by configuration. | Trustworthy acquisition of the access-master and community-master keys, without weakening the PQ strength of the connection. |
| Access portal | Own public HTTPS listener (3), only with role `access`, separate from admin API and data path. Sessions, CSRF protection and Content-Security-Policy as in 5.9 (cookies `HttpOnly`, `Secure`, `SameSite=Strict`). OIDC with `state`, `nonce` and fixed configured redirect URIs. Rate limits (`governor`) per real client IP (trusted-proxy rules as in 5.1) and per target e-mail address or domain. Confirmation links single-use and short-lived. The portal offers only registration, login, token issuance and self-service for one's own account (view and revoke registered keys with fingerprint and time, invalidate open tokens, delete account), no admin functions. | A public, unauthenticated listener needs its own hardening; the limit per target address prevents mail bombing of third-party addresses via registration. |
| Join and key registration | The small master generates its hybrid key pair (Ed25519 + ML-DSA-65) locally and registers the public key when redeeming the token (the key never leaves the small master). In addition it receives a short-lived certificate from the internal CA of the access master (like clients, 2.3) with SAN/URI from `account_id` and role `small_setup`; rotation via the enrollment API, revocation via the revocation list (2.3). On join, the configurable maximum number of registered keys per account is enforced (5.4). Every token issuance, token redemption and key registration is reported to the account holder (e-mail or notice in the portal) and logged in the audit log. New keys start with minimal weight and receive the account trust only after a configurable waiting period; the holder can revoke during this time (notification see above). Deliberate decision: no mandatory confirmation of new keys in the web account; protection via one-time, short-lived token, notification of the holder and self-service revocation. Connection between small master and access master follows the same rules as peer connections: TLS 1.3, X25519MLKEM768, hybrid channel binding, hybrid signatures (5.11). | No weakening compared to peer connections. |
| Rate limiting | `governor` (keyed) for registration and join endpoint (strict), as well as per account for signals | Protection against mass registration and flooding. |
| Account management | Table `access_accounts` (6.7); access accounts are a master-wide resource (not assigned to any zone); suspension and removal only by master-wide `admin` (web panel 2.11, REST API, CLI); `viewer`/`operator` see `login_identity` only masked (5.9); on removal, the certificate (of the small master) and keys go onto the revocation list (2.3). On removal due to abuse, a block entry remains with a hash of the canonicalized `login_identity` (no plaintext; with OIDC additionally issuer + subject); a new registration with this identity requires approval by a master-wide `admin`. The account holder can revoke their keys themselves in the portal (→ revocation list) and delete their account; on self-deletion no block entry is created (data minimization). The retention period of the block entry is configurable (5.10). | Abuse by individual accounts can be stopped without intervening in the community, without the abuser immediately restarting with fresh start trust and a new rate-limit budget; compromised logins or keys can be ended by the holder themselves. |
| Aggregation | Each small setup counts like a client of a zone of the access master; the counting unit is the account (`account_id`); several masters of one account count like one client; zone size is the number of `active` accounts. Own diversity quorum across different accounts (ASN/subnets only increase the weight; `maxminddb`, as in 2.4; ASN bonus only for ASNs that the access master derives itself from the connection IP, capped per vote, configurable), trust per account; the `single_source` flag of the small masters does not exclude from the quorum there, since the access master itself is the diversity layer. Minimum `k` at the access master: at least two independent accounts for a quorum without `single_source`; below that (also with a single account), a report with `send_enabled` goes out only with `single_source = true` (deviating from `k = 1` → `shareable = false`, 5.3, since the access master acts as an aggregator). Only the quorum result goes to the community without `single_source`, with the `operator_id` of the operator and the origin signature of the access master, with signed evidence (number of independent accounts and ASNs/subnets on which the quorum rests); contributions below the quorum go only as `single_source` | Forged identities remain stuck in the access master; for the community it counts like a normal sub-master: sub-master and access master of one operator together one vote per `operator_id` (5.8). The evidence is self-declared by the access master, secured only via the trust/false-alarm rate of its operator (known limitation); the receiver displays/logs the reported ASN count, but it does not feed into the ASN bonus (5.8). |
| Protective rules | Trust gain only with independent confirmations, trust cap, rate limits, source limits and Sybil brake per account apply analogously within the access master (5.3 to 5.5, 5.7); the rule "quorum only with contributions without `single_source`" does not apply at the access master; it applies only towards the community for the quorum result (aggregation) | Existing mechanisms are reused, not weakened. |
| Send/receive mode | Small setups choose `send_enabled` and `receive_mode` (`apply`/`observe`/`none`, 5.7) like all connections; community proposals come only via the access master. | Uniform behavior for all connection types. |
| Pass-through of the key directory | The access master passes the hybrid-signed key directory of the community master (2.4) unchanged to small masters; the signature of the community master is preserved. The small master checks community proposals itself against the directory and origin signatures (5.2), against the community-master key pinned at join. | The access master can neither forge nor alter proposals, only withhold them; it is not a single point of trust. |

---

## 3. Transport and API

| Path | Choice | Reason |
|---|---|---|
| Client ↔ Master | gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybrid channel binding (5.11) | Server streaming for deltas without polling; Protobuf saves bandwidth with 10,000+ clients; HTTP/2 multiplexing. |
| Small master ↔ Access master | as master ↔ master: gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybrid channel binding + hybrid signatures; access-master CA and hybrid access-master key pinned from the enrollment token; the small master authenticates with the certificate of the access-master CA (`small_setup`, 2.12) | Same rules as peer connections; no weakening for small setups. |
| Master ↔ Master | gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybrid channel binding + hybrid signatures (Ed25519 + ML-DSA-65) at payload level | Signatures at message level remain verifiable even when forwarded via third parties (community); mTLS alone authenticates only the channel. |
| Admin | REST (`axum`), JSON, OpenAPI | Easy to script, suitable for browser/curl, separate from the data path (own listener/port). By default bound only to loopback or a configured management network; TLS mandatory (CLI ↔ admin API and reverse proxy of the web panel ↔ admin API: TLS 1.3 only with X25519MLKEM768, 5.11); rate limit (`governor`) for authentication and write endpoints; all write operations are logged in the audit log (`audit_events`). The web panel uses this API exclusively (preferably the same origin via reverse proxy, no CORS; if necessary, CORS with credentials only for explicitly configured origins of the same site; the API checks the `Origin` header on write requests, 5.9). The rate limit applies per account and per real client IP (rules as in 5.1, 5.9). |
| Metrics/health | HTTP (`/metrics`), own listener/port, separate from admin API and data path; `tonic-health` for gRPC | By default bound only to loopback or a configured management network, like the admin API; optionally mTLS or token. No IP addresses as labels; `tonic-health` discloses only the health status, no details (2.7). |
| Access portal (role `access` only) | HTTPS (`axum`), own listener/port, separate from admin API and data path; publicly reachable; TLS 1.3, X25519MLKEM768 preferred (browser path best effort, 5.11) | Self-registration, OIDC callback, e-mail confirmation and token issuance (2.12) require unauthenticated access, which the admin API restricted to loopback/management network does not offer; hardening and scope: 2.12. |
| Fallback pull | HTTPS GET of hybrid-signed snapshot; rollback protection as for the signature of the blocklist | For environments in which long-lived HTTP/2 streams are not possible. |

Protocol details (draft):

| Item | Specification |
|---|---|
| Blocklist synchronization | `Subscribe(from_version)` → first snapshot (if the cursor is too old), then deltas. Every change carries a monotonic `version` per zone. Remote bouncers use the same stream via their own read-only identity. |
| Signature of the blocklist | The master signs every snapshot and every delta hybrid (Ed25519 + ML-DSA-65); the signature covers `zone_id`, `version` (cursor) and `valid_until`. Applies equally to clients, remote bouncers and the pull path. The remote bouncer passes both through unchanged, including the signature, via the pull endpoint. Clients (`swarmblockd`), bouncer agents and, where the target allows it, proxy plugins check both signature parts against the pinned hybrid master key before enforcing, as well as zone, version monotonicity (`version`) and `valid_until`; invalid lists are discarded, and the blocks of the last valid state remain active until their own expiry (ADR-0025). The master dry-run state, the zone dry run and the client/remote-bouncer dry run set by the master (control information bound to the `client_id` or bouncer ID, each with optional expiry time and master time) are part of the signed data (same signature, `version`, `valid_until`, rollback protection); unsigned or invalid values are ignored, and the client or bouncer remains in the last valid state. If `valid_until` of the dry-run information expires and the master is unreachable, a client/bouncer remains in dry run and raises an alarm (also to master-wide `admin`/operators); only a deliberately set expiry time or the optional maximum duration ends dry run. Expiry times are checked against monotonic local time from receipt or against the signed master time, not against wall-clock time alone. Bouncer agents and pull consumers receive no bound control information; for them, the remote bouncer enforces dry run (2.10). Rollback protection for all signed snapshots (stream, fallback pull, publication 2.4): receivers accept only snapshots with `version` ≥ the last accepted version and a still-valid `valid_until`; an old but validly signed snapshot thus cannot reverse allow overrides and revocations. Targets without a verification option (file/HTTP providers, remote-API targets) trust the remote bouncer (2.10). |
| Idempotency | Signals have a client-generated `signal_id` (UUIDv7); the master deduplicates. |
| Batching | Clients send batches (e.g. every 1–5 s or from N signals on), not single events. |
| Backpressure | Server-side limits per stream; clients buffer in outbox (SQLite). |
| Versioning | Protobuf packages with major version (`swarmblock.v1`), additive changes. |
| Auth identity | Client ID, zone and role (`client`, `bouncer`, `small_setup`; for `small_setup`, `account_id` instead of client ID/zone) are derived from the certificate issued by the own CA (SAN/URI). `peer`, `upstream_community`, `downstream_submaster` and `access` exclusively from the locally configured peer table (6.4), by the pinned certificate/key. Never derived from payload fields or HTTP headers. An identity has exactly one role; every endpoint checks the role. The role `bouncer` must not send signals. |
| Channel binding | Immediately after the handshake and before any application data, each side signs with its hybrid key (Ed25519 + ML-DSA-65) a canonical structure: context label `swarmblock-channel-binding-v1`, own role/direction (`initiator`/`responder`), key IDs of both sides (hash of the hybrid public keys), fingerprints of both TLS certificates, protocol version and TLS exporter value (RFC 8446/5705, exporter label `swarmblock-channel-binding-v1`). Each side discards the binding if the counterpart uses its own role (reflection protection). Verified against the registered or pinned hybrid key of the expected identity, never against a supplied key; both partial signatures must be valid, otherwise the connection is aborted. TLS session resumption and 0-RTT (early data) are disabled on all own paths (5.11). |

---

## 4. Scaling model

### 4.1 One binary, two modes

The master binary is controlled via configuration and Cargo features. The core knows only traits.

```rust
#[async_trait]
trait DecisionStore: Send + Sync {
    async fn upsert_signals(&self, batch: &[Signal]) -> Result<()>;
    async fn active_decisions(&self, zone: ZoneId, since: Version) -> Result<Vec<DecisionDelta>>;
    async fn put_decision(&self, d: &Decision) -> Result<Version>;
    async fn expire(&self, now: Timestamp) -> Result<u64>;
}

#[async_trait]
trait DecisionBus: Send + Sync {
    async fn publish(&self, delta: &DecisionDelta) -> Result<()>;
    async fn subscribe(&self, zone: ZoneId, from: Version) -> Result<BoxStream<DecisionDelta>>;
}
```

| Trait | Small | Large |
|---|---|---|
| `DecisionStore` | SQLite (`sqlx`) | PostgreSQL (`sqlx`) |
| `DecisionBus` | `tokio::sync::broadcast` | NATS JetStream |
| Counters/rate limits | In-memory (`governor`, `moka`) | Valkey (shared state) |

### 4.2 Setups

| Property | Small | Large |
|---|---|---|
| Processes | 1 master binary (optionally client on the same host) | N stateless master instances behind LB |
| Storage | SQLite file | PostgreSQL (primary + replicas) |
| Fan-out | in-process | NATS JetStream |
| Clients per master | 1 to a few hundred | up to 10,000+ (and more through additional instances) |
| Operation | `systemctl start`, one config file | Helm/Kustomize, external dependencies |
| HA | none (backup of the SQLite file, e.g. `litestream` optional) | instances redundant; DB and bus according to their own HA mechanisms |

### 4.3 Horizontal scaling in the large setup

| Measure | Description |
|---|---|
| Stateless instances | Each instance holds only caches; the truth lies in DB/bus. Restart/scaling at any time. |
| Distribute streams | Each client holds a server stream to *one* instance; the LB distributes per connection (least connections). Reconnect with `from_version` is lossless. |
| Write path | Signals are batched and written via bulk insert into PostgreSQL; scoring aggregation is incremental. |
| Sharding by IP prefix | The aggregation key is a hash over the prefix (IPv4 /24 bucket, IPv6 /64 bucket) → the same source lands in the same shard (NATS subject partitioning or PostgreSQL partitions by hash). Scoring workers operate per shard. |
| Read relief | Blocklist reads from replicas and the `moka` cache; deltas from the bus instead of the DB. |
| Master hierarchy as scaling | Several masters (zones) relieve each other; the community master processes only aggregated signals. |

Deliberately not part of the draft: distributed consensus between master instances (Raft or similar). The database is the only coordination point.

---

## 5. Scoring model and abuse protection

Goal: an IP must not be blocked globally because of a few failed attempts, spoofed source addresses or a single malicious/compromised participant.

### 5.1 What counts as a signal at all (spoofing exclusion)

| Rule | Reason |
|---|---|
| Only events from a **completed TCP handshake** (HTTP, SSH, SMTP auth, IMAP, etc.) or authenticated application logs can yield signals. | With TCP and a complete handshake, an attacker cannot forge the source IP at will (they would have to receive the replies). |
| **UDP-based services** (DNS, NTP, SSDP, QUIC initial, among others) provide **no** signals, unless the protocol has a return-path verification (e.g. QUIC with retry token / completed handshake). | Source IPs are trivially forgeable with UDP (reflection). This is the main poisoning risk and is explicitly excluded. |
| For reverse proxy/CDN: client IP only from `X-Forwarded-For`/`PROXY` protocol, and only if the direct peer is in the configured **trusted-proxy list**. `X-Forwarded-For` is evaluated **from right to left**; the first entry that is **not** in the trusted-proxy list is authoritative. If the header does not come from a trusted direct peer, it is ignored and the TCP peer address is used. `PROXY` protocol only on listeners reachable exclusively from trusted proxies. | Otherwise anyone can "report" arbitrary IPs via a header; in multi-hop chains or appended proxies, the left-hand entries are attacker-controlled. |
| Scenarios describe **behavior**, not single errors: e.g. ≥ N failed logins against ≥ M accounts within a window, scans of many 404 paths, exploit signatures. | Single failed attempts (typos) do not trigger a signal. |
| Internal/allowlist IPs are discarded in the client **before** signal generation. | No noise, no self-inflicted blocks. |
| IPs are extracted only from fixed fields of the respective service log that are anchored to the line format (e.g. structured journald fields or anchored regex groups), never from parts a user can influence freely (username, URL, User-Agent). Log sources are read only if owner and rights are checked (not writable by unprivileged users); for journald, trustworthy fields such as `_PID`/`_SYSTEMD_UNIT`/`_UID` are used for the origin check. | Prevents log injection and signals from forged log lines. |
| Syslog reception only via TCP from configured sender IPs (allowlist); recommended: TLS (RFC 5425) with the sender's client certificate. Without TLS, syslog counts as a source with reduced trust (no local immediate block, signals only with reduced weight, configurable). Ingest rate limit per sender. UDP syslog is not supported. | With UDP, source IP and content are forgeable (spoofing); the sender allowlist keeps out log lines from third parties, but does not securely authenticate against network proximity (ARP spoofing, relays). |
| Docker/Kubernetes logs are read only from locally configured containers/pods; IPs are extracted, as for file logs, only from anchored fields. | Container logs often contain attacker-controlled content. |

Known residual risks (not fully solvable, only mitigated): attackers behind the same NAT/CGNAT as a victim; attackers who operate compromised hosts and thereby generate *legitimate* signals; botnets with many real IPs. Mitigation through diversity, TTL and prefix handling (5.7).

### 5.2 Signal integrity and origin

| Mechanism | Description |
|---|---|
| Client signature | Every batch is signed with the client's hybrid key (Ed25519 + ML-DSA-65); both partial signatures must verify against the registered hybrid public key. |
| Master signature | Every decision issued by the master and every forwarded aggregate is signed with the hybrid master key and contains `origin_master_id`. |
| Origin chain | Cryptographically bound: the origin master signs the statement itself (the hybrid origin signature remains unchanged). Every forwarding hop appends its ID and signs (hybrid) the hash of the received message, including the chain so far. Receivers discard messages whose chain cannot be verified without gaps, or that exceed the hop limit (5.7, forwarding limit) (loop protection). |
| Replay protection | Client signals: `signal_id` (UUIDv7) + `observed_at`; signals outside a time window (e.g. ± 10 min) or with a known ID are discarded. Master messages: every master-to-master message carries a per-sender, monotonically increasing sequence number and a validity window, both covered by the hybrid signature; receivers persist the last seen sequence number per peer and discard older or duplicate messages. The replay state (last sequence number, seen IDs) is updated only after successful signature verification (see check order). |
| Check order | Fixed order, expensive checks last: (a) connection with `receive_mode = none` (5.7): discard incoming decisions/signals immediately and count them as an audit/metric event, without further checks; otherwise identity/status from mTLS and channel binding (only `active`, not suspended); (b) rate limit and size limit (5.5) as well as hop limit (5.7, forwarding limit); (c) replay check (sequence number/ID, see the "Replay protection" row), read only: it is only checked that the message is neither older nor duplicate; the replay state is not changed here; (d) only then the signature check: first the cheap Ed25519 partial signature, then ML-DSA-65; both must be valid; only after a successful signature check is the replay state (last sequence number, seen IDs) updated, so that forged messages cannot corrupt it; (e) functional processing. Messages that fail an earlier stage are discarded without running later stages. The check cost budget (5.5) limits the number of signature checks per connection. |
| Key directory | Origin signatures of non-adjacent origin masters are checked against the hybrid-signed key directory of the community master (2.4); pinning applies only bilaterally. In federation, the directory of the respective admitting community master applies, obtained via the pinned community peers; small masters obtain it unchanged via the access master and check it against the community-master key pinned at join (2.12). Origins that are not in the directory or are not `active` are discarded. |
| Enrollment | New clients (and bouncers) register with a token (high entropy, single use, bound to **exactly one zone** and an expiry time); the zone is thereby permanently assigned. At registration, the hybrid public key (Ed25519 + ML-DSA-65) of the client/bouncer is stored. Enrollment only via TLS with server authentication (client pins the master CA; TLS 1.3 only with X25519MLKEM768); the enrollment endpoint is strictly rate-limited (`governor`). The token contains (analogous to 2.12, where additionally the community-master key is included) the fingerprints of the master CA and of the hybrid master key (Ed25519 + ML-DSA-65) and is transferred out-of-band (the admin copies it to the host or into the configuration). Since the CA pin authentication is classical, the master already performs the hybrid channel binding (section 3) during enrollment; the client verifies it against the fingerprint from the token and only then pins the hybrid master key; if the fingerprint differs or the binding is invalid, it aborts. Rotation of the hybrid master key: the new key is announced signed by the old hybrid key (key rollover); clients, bouncers and peers accept it only in this way. |
| Client approval | After enrollment, a client is `pending`; its signals do not count. Only after approval by an `operator`/`admin` of the client's zone or master-wide (CLI, REST API or web panel) does it become `active`. Clients and bouncers in status `pending` or `suspended` receive no blocklist stream; their signals are discarded before any further processing. Clients can be `suspended` (signals are discarded, connection refused, running streams actively terminated) or removed (running streams likewise actively terminated); on removal, the certificate and key go onto the revocation list (2.3). |

### 5.3 Thresholds: diversity instead of volume

For each IP (or prefix), the master calculates a score from weighted, *independent* observations.

| Element | Rule |
|---|---|
| Scenario weight | Each scenario has a base weight `w_s` (e.g. SSH brute force low to medium, known exploit signature high). |
| Diversity | Counted are **different clients/hosts**, with saturation: the contribution of one client is limited (`min(count, cap)`); additional reports from the same client barely increase the score. |
| Local minimum quorum | A decision requires reports from at least `k` different clients; `k` scales with the zone size (default e.g. 2–3 for sufficiently large zones). In small zones `k = 1` is permitted; such decisions carry `shareable = false` and never leave the zone. **Zone size** = number of clients in status `active`, regardless of online status and last contact (`pending`/`suspended` do not count); connection drops or flooding therefore cannot lower `k`. `k` is derived from configurable tiers of the zone size with hysteresis (no flapping on small fluctuations). If `k` changes (size change or policy change), the master re-evaluates existing decisions that arose only with the lower `k`; if they do not meet the new `k`, they expire or are withdrawn. A higher `shareable` or the removal of `single_source` arises only through re-evaluation with full quorum, never by changing `k`. Changes to the zone policy (`k`, tiers) are recorded in the audit log (5.9). Exception for the access master (2.12, 5.8): minimum `k` of at least two independent accounts for a quorum without `single_source`; below that, reports with `send_enabled` go out only with `single_source = true`, not with `shareable = false` (the access master serves as an aggregator). |
| Outgoing messages (decisions, signals, aggregates) | A message that meets the zone's full diversity quorum goes out normally to peers/community. If it does not meet it, it goes out only with `send_enabled = true` and exclusively with `single_source = true`; decisions with `shareable = false` do not go out at all. The master alone derives `shareable` and `single_source` from the quorum calculation; they cannot be set manually and are covered by the origin signature (6.2). Manual blocks have no quorum: wide admin blocks (`override_class = admin_wide`) are always `shareable = false` and never leave the master; manual blocks up to /24 or /64 go out only with `send_enabled = true` and only with `single_source = true`. |
| Time window | Observations must lie within a window (e.g. several minutes to hours) *and* be spread over at least a minimum span, so that a burst by an attacker (or a compromised source) does not take effect immediately. |
| Trust weighting | Contribution = `w_s * trust(client)`; see 5.4. |
| Threshold | `score >= T_local` → decision (TTL). The threshold is configurable per zone/scenario. |

Sketch of the evaluation (non-normative):

```
score(ip) = decay( Σ_{clients c} min( cap, Σ_{signals s of c} w_scenario(s) ) * trust(c) )
decision  = score >= T  AND  distinct_clients >= k  AND  not allowlisted(ip)
```

### 5.4 Reputation and trust

| Object | Mechanism |
|---|---|
| Client | Starts with low `trust` (e.g. 0.1). Rises slowly with subsequently "confirmed" signals (other independent clients later report the same IP); falls for refuted or allowlist-hit signals. Cap, so that no single client can decide alone. For trust gain, only confirmations from a different subnet (different /24 for IPv4, /48 for IPv6) **or** a different ASN than the confirmed client count. A stricter setting that requires both (`require_both`) is rejected by the policy validation, since no ASN source exists. Confirmations from a different operator (different `operator_id`) count more, capped per confirming source; confirmations from a different zone of the same operator count as within the zone. Trust also grows in single-operator zones, provided the clients are in different subnets; mutual confirmations from the same subnet/ASN bring no trust. |
| Trust gain | Capped per period (maximum increase per time unit, configurable). After anomalies (false alarm, rate-limit violation), a cool-down period (configurable) applies, during which trust cannot rise. |
| Peer master | Own trust tier per peer (e.g. `untrusted` / `observer` / `trusted` / `core`), assigned manually (operator decision) and adjusted automatically (confirmation vs. false-alarm rate). |
| New participants | Low weight; signals from new participants alone cannot trigger a decision (Sybil protection: many new identities ≠ many independent observers). New sub-masters are admitted at community level via vouching by an existing participant and approval by the community operator (who assigns the `operator_id`), and start with low trust. Self-service admission exists only via an access master (login, enrollment token, low starting trust, no manual approval; 2.12), not directly at community masters. |
| Sybil brake | Per zone/operator, a limited number of client identities with voting weight; diversity is additionally assessed via the subnet/ASN of the *clients* (not of the reported IP). At community level the same applies to sub-masters: at most one vote per `operator_id` in the quorum, regardless of the number of its sub-masters. At the access master it applies analogously per account (`account_id`): a limited, configurable number of registered master keys with voting weight per account (enforced at join, 2.12); diversity additionally via ASN/subnet of the small setups. An access master uses the `operator_id` of its operator and does not count per account towards the community; sub-masters and the access master of the same operator together count as one vote. |
| Abuse detection | A client with a conspicuous false-alarm rate (many signals on allowlist/counterexample IPs) is automatically downgraded and an alarm is raised. |

### 5.5 Rate limits, dedup, allowlists

| Measure | Details |
|---|---|
| Rate limits | `governor` per client ID and per peer ID (signals/min, batch size, number of distinct IPs/min). Exceeding → throttling, trust deduction, audit event. |
| Check cost budget | Per connection, a budget limits the number of signature checks per time unit (in addition to the message-based rate limits; order of checks: 5.2, "Check order"). Repeatedly invalid signatures → throttling, trust deduction, audit event. |
| Deduplication | Key `(client_id, ip, scenario, window)` with `moka`/DB; multiple reports count only to a limited extent. For IPv6, counting per scenario is configurable, by default per /64 instead of per single address; affects counting/storage. Whether a single address or the /64 is blocked is determined by the scenario (see "Prefix aggregation"). |
| Hard caps | Configurable maxima for entries per zone/client/scenario in the store, for entries in the client's nftables set, for streams per master instance, and for snapshot/delta size. When exceeded, entries with the lowest score or shortest remaining TTL are evicted and an alarm/audit event is triggered. |
| Built-in allowlist | Private/reserved networks (RFC 1918, loopback, link-local, ULA, multicast, documentation networks), IANA special-purpose networks. These are *never* signaled or blocked. |
| Configurable allowlist | Own infrastructure and egress IPs, customer IPs, VPN gateways, monitoring. Per zone and globally per master, via admin API. |
| Known services | Lists for CDNs and verified search-engine crawlers: automatically published vendor lists plus verification of crawlers via reverse DNS + forward DNS (`hickory-resolver`). External lists only over HTTPS with server certificate verification; large changes compared with the last state (threshold configurable) are not adopted automatically but require operator confirmation; DNS verification via a validating resolver (DNSSEC, where available). |
| Protection of own IPs | The master discards decisions (incoming from peers/community) that concern IPs of the **own** allowlist (global and of the affected zone) or of own clients **in status `active`** (only the same zone; `pending`/`suspended` do not count). Across zones only the global allowlist applies. If decisions or local signals concern the IP of an own `active` client (in particular signals from another zone), the master generates an audit event and an alarm so that an operator decides. In addition, the master automatically excludes the endpoints of all configured peers/community masters and the admin/management networks from decisions. The client additionally applies a local allowlist during enforcement, also for local immediate blocks (defense in depth). |
| Prefix aggregation | Aggregation to /24 (IPv4) or /64 (IPv6) only with many single IPs in the same prefix **and** a raised threshold; never automatic blocking of larger networks. For IPv6, the scenario determines whether a single address or the /64 is blocked. |
| Local immediate block | "Clear" means: the scenario is marked as clear **and** the event comes from a completed TCP handshake **and** the IP comes from an authenticated or structured field of a local, rights-checked source (files/journald of the host). Syslog reception and container logs trigger no local immediate block, unless syslog runs over TLS with the sender's client certificate. Per IP, the number of local immediate blocks per time period is limited (configurable); afterwards only the report to the master takes place. Allow overrides from the master and allowlist changes remove existing local immediate blocks at once. TTL short and capped; the entry counts against the hard caps of the client's set. Never passed on to other clients/peers; the master evaluates the signal reported in parallel regularly (quorum, trust). The client can thereby protect only itself and cannot influence other participants. |
| Dry run | Per client or bouncer, per zone and per master (`dry_run`); effective is the OR combination of master-global, zone switch, master client/bouncer switch and local switch. Blocks already set remain on entering dry run and expire via TTL. The master switch per bouncer applies only to registered remote bouncers; bouncer agents and pull consumers have none (2.10). Optionally time-limited: when switching on, an expiry time can be set (part of the signed control information or local; checked against monotonic time or signed master time); afterwards enforcement resumes (initial reconciliation as on leaving; without a valid current snapshot, the last validly signed state with a TTL not yet expired, plus an alarm); without a deadline, unlimited with a periodic alarm, optionally with a configurable maximum duration without extension (default: off). Expiry of `valid_until` while the master is unreachable does not end dry run (alarm; distinction see 2.2). Signals and decisions from dry-run setups are passed on normally to peers/community and count in full. Signals, evaluation, decisions, distribution and all checks (signature, never-block, allowlist, prefix limits, caps) continue unchanged; the only difference is that the enforcer sets no new blocks, including no local immediate blocks; removals (allow overrides, allowlist changes, TTL expiry) it continues to perform. Blocks that would have been set, and rejected entries, are logged as "would block" or "would be rejected" (log, metric, web panel statistics; 2.7, 2.11). When leaving (also through expiry of the deadline, as well as on restart/initial synchronization), the enforcer takes over the validly signed snapshot as initial reconciliation: hard caps and prefix/overlap checks continue to apply, the enforcer's rate limit does not apply to this; entries above the cap are handled according to the eviction rule (see "Hard caps"). Local immediate blocks from the dry-run period are not made up for. |

### 5.6 TTL, decay, overrides

| Mechanism | Description |
|---|---|
| TTL | Every decision has `expires_at`. No permanent automatic blocks. |
| Exponential backoff | Repeat offenders: the duration doubles with each renewed decision (e.g. 1 h → 4 h → 16 h → …) up to a configured maximum. |
| Score decay | Scores decay exponentially (half-life per scenario); old observations lose weight. |
| Manual override | The operator can set an unblock (allow decision with precedence) or a block. For `operator`, manual blocks are limited to the same prefix limit as automatic decisions (/24 or /64, 5.5 "Prefix aggregation"); `admin` may set wider prefixes (`override_class = admin_wide`), only with an audit entry (`audit_id`), mandatory reason, mandatory TTL (with cap), absolute floor (default /16 or /32, only configurable narrower) and a configurable cap on the number of wide blocks (2.2). Never-block and allowlist always apply: the master checks manual blocks already at creation against the global/zonal allowlist and never-block entries and shows the admin the ranges that were cut out; the enforcer cuts out the gap (2.2) and reports splits/rejections to the master. Wide admin blocks are never passed on to peers/community (5.3). Overrides are versioned and propagated **as their own decision type** (clients, peers). |
| Unblock propagation | Allow overrides are distributed to clients as deltas (remove) and to peers as counter-reports (hybrid-signed), affecting their evaluation, not as a command. Counter-reports from peers act trust-weighted on the own evaluation, are subject to the source limits (5.7) and a rate limit; on their own they do not lift a local or foreign decision. |
| Revocation | Withdrawal of a decision by the originating master is distributed hybrid-signed; receivers decide according to their own policy. The revocation is bound to `decision_id` and `version` and lifts exactly that version only (not newer decisions for the same IP). |

### 5.7 Local decision authority and peer evaluation

| Rule | Description |
|---|---|
| Own policy | Each master has its own policy: own threshold `T_peer`, minimum trust tier per sender, permitted scenarios, maximum TTL for foreign decisions. Foreign decisions with a target prefix wider than /24 (IPv4) or /64 (IPv6) are always rejected. |
| Source limits and kill switch | Per peer/community source, configurable caps for new adopted decisions per time unit and for the total covered address range; when exceeded, further decisions of this source are not adopted and an alarm is raised. The limits and the hard caps (5.5) apply equally to `observe` decisions (count, covered address range, storage duration/TTL); when exceeded, further ones are discarded and an alarm is raised. Via the admin API, an operator can deactivate a source immediately; all decisions adopted from it (recognizable by `source`/`origin_master_id`) are then withdrawn. |
| Foreign signals as input | Aggregates received from peers flow into the own score with `trust(peer)` weight; they are **not** direct block commands. |
| Quorum at peer level | A foreign decision is adopted only when the sum of weighted peer reports **and**, optionally, local observations reaches `T_peer` and at least `k_peer` independent peers/origin masters are involved. Only cryptographically verified origin signatures are counted: masters of the same operator together count as one vote, provided an `operator_id` is known for the origin master (key directory, 2.4); without a known `operator_id` (purely bilateral peers), deliberately one vote per `origin_master_id` counts, which is why such peers are trusted manually (trust tier, 5.4). Per IP and time window, dedup key `(operator_id or origin_master_id, ip, window)`, independent of the forwarding path – never based on the reported chain. Contributions with `single_source = true` count only with a configurable minimum weight; the quorum must contain at least `k_peer` contributions without `single_source`; even a sum of single sources alone is never sufficient. |
| Layering | Foreign decisions are stored separately from local ones (`source = local|peer|community`), so that origin, auditability and selective revocation remain possible. Decisions received via `receive_mode = observe` are additionally marked locally as not enforced: they are stored and shown in statistics/web panel, but never distributed to clients/bouncers/peers and never enforced. |
| Send/receive mode per source | Configurable separately per peer and community connection: sending (`send_enabled`: yes/no) and receiving (`receive_mode`): `apply` (apply/enforce according to own policy, as before), `observe` (receive, store, visible in statistics/web panel, never distributed, not enforced) or `none` (not subscribed). With `none`, incoming decisions/signals of this connection (the counterpart can push in the bidirectional stream) are nevertheless discarded immediately (check order 5.2, stage (a), without further checks) and counted as audit/metric events. "Share-only" is a preset: sending = yes, receiving = `none` or `observe`. The receive mode of a connection is not `action = observe` (canary, 6.2). All protective mechanisms (vouching, `operator_id`, quorum, signatures, rate limits, source limits) apply unchanged; sending follows the rule for outgoing messages (5.3: without full quorum only as `single_source = true`, never `shareable = false`) and the privacy rules (5.10). |
| Distribution | Own, confirmed decisions go to all clients of the respective zone; forwarding to peers according to policy (e.g. only local decisions or only above a minimum score), but only according to the rule for outgoing messages (5.3): full diversity quorum normally, otherwise only as `single_source = true`, never `shareable = false`. Data scope: 5.10. |
| Forwarding limit | Peer decisions are forwarded only with restrictions (TTL capping, hop limit), to prevent amplification/cascades. The only place where the hop limit is defined: a configurable maximum hop limit; messages above it are discarded (check order 5.2, stage (b)). References in 5.2, 6.2 and 6.6 point here. |

### 5.8 Canary and consensus at community level

| Mechanism | Description |
|---|---|
| Independence quorum | A global decision arises only if at least `k_c` **independent** sub-masters (different `operator_id` required; ASN diversity is not a mandatory criterion, it only increases the weight, capped per vote and configurable, and only for ASNs that the receiver itself derives from the connection IP or verified origin data) have reported the IP. Only verified origin signatures are counted (dedup `(origin_master_id, ip, window)`, independent of the forwarding path, never based on the reported list). At least `k_c` of the contributions must be without `single_source`; single sources (`single_source = true`) count only with minimum weight, and even in total never alone as a quorum. |
| Weighting | Sub-masters with higher trust count more; new ones count little; no sub-master can form a quorum alone. Single sources (`single_source = true`) count only with a configurable minimum weight. Share-only participants (receive mode `none`/`observe`) have the same weight as others; trust depends only on the confirmation/false-alarm rate, not on whether someone applies lists. |
| Canary tier | New global decisions are first distributed as `observe`/`canary` to a small, voluntary subset; feedback (false alarms, allowlist hits) decides on full distribution. |
| Counter-evidence | Sub-masters can file disputes (`dispute`) ("legitimate traffic from this IP"); a single dispute marks the decision and pauses further distribution only for a limited time (configurable). Permanent lowering or withdrawal only with a dispute quorum of its own (independent `operator_id`, verified origin signatures, trust-weighted, analogous to the independence quorum). Disputes are rate-limited per `operator_id` and feed into its trust; disputes that later prove to be wrong lower the trust. |
| Distribution rule | Community decisions are always only **proposals** with confidence and TTL, not a mandatory list; sub-masters adopt them according to their own policy (5.7). |
| Access master | An access master first forms its own diversity quorum across different accounts (ASNs/subnets only increase the weight), with the same rules as in 5.3 to 5.5 and 5.7 (small setups like clients of a zone; the counting unit is the account, zone size is the number of `active` accounts; the `single_source` flag of small masters does not exclude from the quorum there). Minimum `k`: at least two independent accounts for a quorum without `single_source`; below that, reports with `send_enabled` go out only with `single_source = true` (exception to `k = 1` → `shareable = false`, 5.3). Only the quorum result is reported to the community without `single_source`, with the `operator_id` of its operator and an origin signature, with a signed evidence field (number of independent accounts and ASNs/subnets on which the quorum rests), on which the community can base its weighting; contributions below the quorum go only as `single_source`. There it counts like any sub-master; reports from a sub-master and the access master of one operator together count as one vote per `operator_id`. Limitation: the details are self-declared by the access master and secured only via the trust/false-alarm rate of its operator; the reported ASN count is displayed/logged, but does not feed into the ASN bonus (only self-derived ASNs, capped per vote). Admission to the community itself remains vouching (5.4). |
| Protection against cutting off | Community masters do not distribute IPs from their own allowlist (search engines, CDNs, root servers, large cloud resolvers). |

### 5.9 Admin access, roles and sessions

| Mechanism | Description |
|---|---|
| Roles | `viewer` (read only), `operator` (decisions/overrides, client approval), `admin` (peers, zones, configuration, users). Each role assignment applies to a scope: a zone (e.g. `operator@zone-a`) or master-wide (operator). Zone-scoped roles see and change only the data of their zone(s): clients, approvals, overrides, zone policy, dry-run status of their clients and bouncers, dry-run switch of their zone, statistics (no master-wide trust values of other zones/peers) and audit entries of their zone. Dry-run alarms (periodic, expired `valid_until` without a reachable master) additionally always go to master-wide `admin`/operators, not only to the zone. Master-wide configuration (peers, community connections, master dry run (the zone switch lies with the `admin` of the zone or master-wide), user management, global allowlist) remains reserved for master-wide `admin`s. Every endpoint of the admin API is assigned a minimum role and a scope and checks both server-side; panel, CLI and REST use the same check. Rejection reasons with concrete IPs (never-block/allowlist, dry-run statistics) are visible only from `operator` upwards; `viewer` sees only aggregated counters. Access accounts (2.12, 6.7) are a master-wide resource: suspension, removal and approval of new registrations only by master-wide `admin`; `viewer`/`operator` see `login_identity` only masked. |
| Local users | Password (hash with `argon2`, Argon2id) + TOTP (`totp-rs`); intended for small setups. |
| OIDC (optional) | `openidconnect` with authorization code + PKCE. |
| CLI/scripts | API tokens (≥ 256 bits of randomness, stored as `blake3` hash, constant-time comparison), bound to role and scope, with an expiry date. |
| Browser sessions | Cookies `HttpOnly`, `Secure`, `SameSite=Strict` plus CSRF protection. |
| Origin/CORS | CORS with credentials only for explicitly configured origins of the same site (same registrable domain); cross-site operation is not supported (`SameSite=None` not permitted). For write requests, the API checks the `Origin` header against this list and rejects deviating ones. |
| Web panel hardening | Strict Content-Security-Policy (no inline script, `frame-ancestors 'none'`), delivered by the reverse proxy (2.11). |
| Foreign strings | Strings from peers, community and clients (scenario names, peer IDs, `scenarios`) are validated server-side against an allowed character and length scheme and rendered in the frontend exclusively as text (no `dangerouslySetInnerHTML`). |
| Login protection | Rate limit and backoff for logins per account and per real client IP; the client IP comes from `X-Forwarded-For` only from the configured trusted reverse proxy (same rules as 5.1). After failed attempts, temporary account block or increasing backoff. |
| Audit | All write operations (incl. client approval/suspension, user, role and peer changes, as well as switching into or out of dry run) are recorded in `audit_events`. The dry-run switch (client, bouncer, zone or master, including setting or changing the expiry time) requires `admin` (zone: `admin` of the zone or master-wide). |
| Network | Admin API by default only on loopback/management network, TLS mandatory (section 3). |
| PQ | Passwords (`argon2`) and TOTP are symmetric or hash-based and are not affected in any relevant way by quantum attacks (5.11). Limitation: this concerns only the method, not the transport; the browser login to the web panel is only best-effort PQ-protected (5.11). |

### 5.10 Privacy and data minimization

| Rule | Description |
|---|---|
| Scope towards peers/community | IP + scenario + time + aggregate evidence (counters, time spans, number of accounts/paths; for access master reports, signed: number of independent accounts and ASNs/subnets of the quorum). |
| Not transmitted | No client IDs, no host names, no raw logs. The sender appears only as a master/`operator_id` key. |
| Raw logs | Remain local on the client. |
| Retention | Retention periods for signals, decisions, statistics and audit log are configurable. |
| Access accounts | Only the data necessary for login and notification; `login_identity` is masked in interfaces. The assignment account ↔ reported signals is stored only as long as it is needed for quorum/trust (retention configurable). On self-deletion, all data including assignments is completely deleted; on removal due to abuse, only the block entry with identity hash remains (retention period configurable). No account data goes to the community, only the aggregate under the `operator_id` of the access master. |
| Intra-zone | Decisions with `shareable = false` never leave the zone. |

### 5.11 Post-quantum security

| Area | Method | Remark |
|---|---|---|
| TLS key exchange (own paths) | `rustls` 0.23 with provider `aws-lc-rs`; TLS 1.3 only; single key-exchange group X25519MLKEM768 (hybrid) | No classical fallback. Own paths: client ↔ master, remote bouncer ↔ master, master ↔ peer, master ↔ community, community ↔ community, small master ↔ access master, bouncer agent/reverse proxy ↔ pull endpoint of the remote bouncer, CLI ↔ admin API, reverse proxy (web panel) ↔ admin API. The feature `prefer-post-quantum` is not sufficient (a classical fallback would remain); the crypto provider is restricted to the one group. |
| Symmetric methods | Only `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` | 256-bit keys, since Grover's algorithm halves the effective strength of symmetric keys. |
| Certificates | Classical (Ed25519, `rcgen`), internal CA per master | No Rust crate supports hybrid X.509 certificates; certificates alone are therefore not PQ-protected. |
| Hybrid channel binding | Immediately after the handshake, before all application data: each side signs with its hybrid key (Ed25519 + ML-DSA-65) a canonical structure consisting of the label `swarmblock-channel-binding-v1`, its own role/direction (`initiator`/`responder`), the key IDs of both sides (hash of the hybrid public keys), the fingerprints of both TLS certificates, the protocol version and the TLS exporter value (same label as exporter label) | Both partial signatures must be valid, otherwise the connection is aborted. Each side rejects the counterpart if it uses the side's own role (reflection protection); label, role, identities and version separate the domain against cross-protocol reuse. The check is performed against the hybrid key of the expected identity that was registered at enrollment or is pinned for peers, never against a key supplied in the message. Enrollment is thus also PQ-bound: the channel binding already runs there and is checked against the master fingerprint from the token transferred out-of-band (5.2). TLS session resumption and 0-RTT are disabled on all own paths (otherwise the fresh binding would be lost, or data would arrive before it). An attacker must break both Ed25519 and ML-DSA. |
| Pull endpoint: token path | Key exchange X25519MLKEM768 mandatory (no fallback); authentication of the consumer classically via token, without channel binding; bouncer agent, by contrast, mTLS with hybrid channel binding (registered hybrid key) | The only exception to "own paths strictly" (1.3): proxy plugins/providers have no hybrid key. PQ key exchange is possible with nginx (OpenSSL ≥ 3.5), Traefik (Go ≥ 1.24) and Envoy; PQ authentication via channel binding is not. List integrity is secured independently of this by the master's hybrid end-to-end signature (section 3). Pull tokens: one zone, configured consumer networks, expiry date, revocation via the revocation list (2.3), management by `operator`/`admin` (2.10). |
| Signatures at application level | Hybrid (AND): Ed25519 + ML-DSA-65 (NIST category 3), both must verify | Signal batches, decisions (origin signature), hop signatures, master-to-master messages (sequence numbers), revocations, revocation list, unblock counter-reports, scenario packages, snapshots, community proposals. Sizes: 6.6. |
| Crypto library | `aws-lc-rs` (TLS provider, ML-KEM, ML-DSA, Ed25519); `ed25519-dalek` is dropped | ML-DSA-65 via the stable module `aws_lc_rs::signature` (checked from `aws-lc-rs` 1.20 on); no `unstable` feature needed. Pin the version and check on updates. C/ASM dependency, see 2.8. |
| Hashes, tokens, key store | `blake3` (256 bit); API tokens with ≥ 256 bits of randomness; `KeyStore` file with 256-bit symmetric encryption | Marked as PQ-sufficient. |
| Passwords, TOTP | `argon2` (Argon2id), `totp-rs` | Symmetric/hash-based, not affected. |
| Third-party components: infrastructure (mandatory) | PostgreSQL and Valkey built against OpenSSL ≥ 3.5, configured with X25519MLKEM768; NATS server with Go ≥ 1.24; the reverse proxy of the web panel must support X25519MLKEM768 towards the master | `sqlx`, `async-nats` and `redis` connect client-side via `rustls` and offer only the hybrid group; a connection to non-PQ-capable infrastructure fails (enforced by configuration). In addition, the master logs/checks the negotiated group at startup. |
| Third-party components: external (best effort) | Hybrid group preferred, classical fallback allowed | Browser ↔ reverse proxy of the web panel, browser ↔ access portal, Cloudflare/AWS/OPNsense APIs, downloads of vendor lists and the MaxMind DB, OIDC providers. Limitation: web PKI certificates in the browser are classical; the authenticity of these external connections is therefore not PQ-protected. Checksums of files loaded over the same channel (vendor lists, MaxMind DB) provide no protection against an active attacker on that channel. Where the vendor offers signatures, they are checked; otherwise the protection rests on operator confirmation of large changes (5.5) and plausibility checks – known limitation. |
| Principle | Own paths strict, infrastructure mandatory, external best effort | Existing security mechanisms (pinning, revocation list, rate limits) remain unchanged. |

---

## 6. Data model (rough)

Notation: Protobuf-like field lists; details are fixed during the specification.

### 6.1 Signal

| Field | Type | Description |
|---|---|---|
| `signal_id` | UUIDv7 | Dedup/replay protection |
| `client_id` | string | derived from certificate |
| `zone_id` | string | derived from certificate |
| `source_ip` | bytes (4/16) | reported IP |
| `scenario` | string | e.g. `ssh-bruteforce` |
| `severity` | u8 | base severity from the scenario |
| `evidence` | struct | counters, time span, protocol, `tcp_established: bool`, number of distinct accounts/paths (no raw logs, no user names). All fields, including `tcp_established`, are client statements and cannot be verified by the master; only the diversity quorum and trust provide protection (see 5.3/5.4). |
| `observed_at` | timestamp | observation time |
| `signature` | bytes | hybrid signature (Ed25519 + ML-DSA-65, AND) over the canonical serialization; 64 B + 3,309 B (6.6) |

### 6.2 Decision

| Field | Type | Description |
|---|---|---|
| `decision_id` | UUIDv7 | |
| `version` | u64 | monotonic per zone |
| `zone_id` | string | zone to which the decision belongs (the `version` is per zone) |
| `shareable` | bool | `false` for decisions that arose only with a reduced quorum (e.g. `k = 1`); they never leave the zone. Derived by the master from the quorum calculation, not settable manually, covered by the origin signature |
| `override_class` | enum | `none`, `admin_wide`; only with `source = manual`. `admin_wide` marks wide admin blocks (wider than /24 or /64); part of the hybrid-signed master blocklist data, checked by the enforcer/bouncer agent itself against the master signature (2.2, 2.10); always `shareable = false` |
| `audit_id` | string | reference to the audit entry (5.6); mandatory for `override_class = admin_wide`; covered by the origin signature |
| `single_source` | bool | `true` for outgoing messages (signal aggregate, aggregate evidence) below the full diversity quorum; receivers weight them minimally and do not count them toward `k_peer`/`k_c` (5.7, 5.8). Same field in the outgoing aggregate; derived by the master, not settable manually, covered by the origin signature. Manual blocks up to /24 or /64 go out only with `single_source = true` (5.3) |
| `target` | IP or CIDR | |
| `action` | enum | `block`, `allow` (override), `observe` (canary distribution, 5.8). Not to be confused with `receive_mode = observe` of a connection (6.4): decisions received that way are marked locally as not enforced and never distributed. |
| `source` | enum | `local`, `peer`, `community`, `manual` |
| `score` | float | score at decision time |
| `confidence` | float | share of independent confirmations |
| `scenarios` | list | involved scenarios |
| `created_at`, `expires_at` | timestamp | TTL |
| `strike` | u8 | backoff level |
| `origin_master_id` | string | origin |
| `provenance` | list | list of `(master_id, hop_signature)` (hybrid hop signatures), limited by the hop limit (5.7) |
| `signature` | bytes | hybrid origin signature of the origin master (Ed25519 + ML-DSA-65; 6.6) |

### 6.3 Zone

A master manages one or more zones (default: one); each zone has its own policy, its own quorum and its own allowlist.

| Field | Type | Description |
|---|---|---|
| `zone_id` | string | |
| `master_id` | string | |
| `policy` | struct | `T_local`, `k` (tiers with hysteresis based on the number of `active` clients, 5.3), window, scenario weights, TTL limits |
| `trusted_proxies` | list CIDR | |
| `allowlist_ref` | ref | zone-specific allowlist |
| `dry_run` (zone) | bool | zone switch, signed (part of the control information, section 3); settable only by `admin` of the zone or master-wide, audited; applies to all clients and bouncers of the zone (OR combination, 5.5) |
| `dry_run_until` (zone) | timestamp, optional | optional expiry time of the zone switch (checked against monotonic time or signed master time, 2.2); empty = unlimited |
| `dry_run` (master configuration, not a zone field) | bool | `dry_run` on the master applies to all its zones, clients and bouncers (OR combination with zone and client/bouncer switches, 5.5); optional expiry time; optional configurable maximum duration for dry run without extension (default: off) |
| `clients` | list | clients with `client_id`, hybrid public key (Ed25519 + ML-DSA-65), `trust`, `status` (`pending` / `active` / `suspended`), `dry_run` (bool, client dry run set by the master, signed and bound to `client_id`; effective via OR combination with local, zone and master switch, 5.5), `dry_run_until` (optional expiry time), `enrolled_at`, `last_seen`; removed clients are deleted, and their certificate/key goes onto the revocation list. Each client additionally stores the pinned hybrid master key (Ed25519 + ML-DSA-65, like `master_public_key` in 6.5; stored at enrollment) for checking the blocklist signature; pinned via the fingerprint in the enrollment token after successful channel binding, rotation only via key rollover (5.2) |

### 6.4 Peer

| Field | Type | Description |
|---|---|---|
| `peer_id` | string | |
| `operator_id` | string | operator identity assigned by the community operator on admission (after vouching); the quorum counts at most 1 vote per operator_id |
| `endpoint` | URL | |
| `public_key` | bytes | hybrid public key (Ed25519 + ML-DSA-65; 32 B + 1,952 B); for non-adjacent origin masters, the key directory is authoritative (2.4, 5.2) |
| `tls_identity` | string | pinned certificate (peer pinning; together with the pinned hybrid `public_key`) |
| `trust_level` | enum | `untrusted` / `observer` / `trusted` / `core` |
| `trust_score` | float | dynamic |
| `role` | enum | `peer`, `upstream_community`, `downstream_submaster`, `access` (access master, from the perspective of the small master), `small_setup` (small master, from the perspective of the access master; account reference in 6.7) |
| `account_id` | string | only for `role = small_setup`: reference to the access account (6.7); matches the `account_id` in the certificate (SAN/URI) |
| `send_enabled` | bool | sending to this connection yes/no; without full quorum only with `single_source = true`, never `shareable = false` (5.3/5.10) |
| `receive_mode` | enum | `apply` / `observe` / `none` (receive mode of the connection, 5.7) |
| `accept_policy` | struct | scenarios, max TTL, minimum score; foreign decisions wider than /24 or /64 are always rejected (5.7) |
| `forward_policy` | struct | which decisions are forwarded |
| `rate_limits` | struct | |

### 6.5 Bouncer

| Field | Type | Description |
|---|---|---|
| `bouncer_id` | string | derived from the certificate |
| `zone_id` | string | zone whose blocklist is read (enrollment token bound to exactly one zone) |
| `role` | enum | `bouncer` (read only, no signals) |
| `status` | enum | `pending` / `active` / `suspended` (as for clients) |
| `dry_run` | bool | dry run of the registered remote bouncer, set by the master, signed and bound to `bouncer_id` (not for bouncer agents/pull consumers); effective via OR combination with the local, zone and master switch (5.5) |
| `dry_run_until` | timestamp, optional | optional expiry time; empty = unlimited |
| `public_key` | bytes | hybrid public key (Ed25519 + ML-DSA-65), registered at enrollment; for the channel binding (5.11) |
| `master_public_key` | bytes | pinned hybrid master key (Ed25519 + ML-DSA-65) for checking the blocklist signature (section 3); stored at enrollment (pinned via the fingerprint in the enrollment token after successful channel binding, rotation only via key rollover; 5.2); applies to bouncer agent and proxy plugins |

### 6.6 Sizes of hybrid keys and signatures

| Object | Ed25519 | ML-DSA-65 | Hybrid (both) |
|---|---|---|---|
| Public key | 32 B | 1,952 B | 1,984 B |
| Signature | 64 B | 3,309 B | 3,373 B |

Impact: every signature and every public key is significantly larger than with pure Ed25519. Batching of signals (one signature per batch instead of per signal, section 3) is therefore more important. Every hop of the origin chain (`provenance`) adds a hybrid signature; the hop limit (5.7) therefore also limits the size of the origin chain.

### 6.7 Access account

Only on the access master (role `access`); one account = one operator identity.

| Field | Type | Description |
|---|---|---|
| `account_id` | string | operator identity at the access master; reference for the Sybil brake per account (5.4) |
| `login_identity` | struct | OIDC issuer and subject (with an e-mail reported as verified by the provider), or verified e-mail address; e-mail canonicalized (lowercase, removal of plus suffixes, provider-specific dot rules configurable) before comparison, domain checking and hashing |
| `master_public_keys` | list | registered hybrid public keys (Ed25519 + ML-DSA-65) of this account's small masters, stored when the enrollment token is redeemed (2.12), per key with fingerprint and registration time; revocable by the account holder; new keys carry only minimal weight until the end of a configurable waiting period, and only then receive the account trust (2.12) |
| `trust` | float | low starting trust; increases only with independent confirmations, with a cap (5.4) |
| `status` | enum | `active` / `suspended` (suspension, connection refused; on removal, revocation list, 2.3) / `removed` (only as a block entry with a hash of the canonicalized `login_identity` (with OIDC additionally issuer + subject), without plaintext and without other fields, after removal by a master-wide `admin` due to abuse; new registration only with approval by a master-wide `admin`; retention period configurable, 5.10; on self-deletion no entry) |
| `created_at` | timestamp | time of registration |

---

## 7. Comparison with CrowdSec

| Aspect | CrowdSec | swarmblock (draft) |
|---|---|---|
| Language | Go | Rust |
| Basic idea | Evaluate logs locally, signals to central community API, blocklists back | same |
| Topology | Agent ↔ local API ↔ central community API | Client → master (zone) ↔ peer master, community master → sub-master (hierarchy) |
| Exchange between operators | via central community API | master-to-master (peers) and federated community masters; no central operator |
| Decision authority | local policy plus community lists | explicitly per master: foreign signals are inputs with trust weight |
| Anti-poisoning | reputation mechanisms on the side of the central platform | anchored in the protocol: handshake requirement, diversity quorum, signed origin, peer trust, canary |
| Scaling | operated centrally | Small (SQLite, one binary) to Large (PostgreSQL + bus, stateless master) |
| Bouncer | separate bouncer components | client enforcer (nftables, iptables/ipset, ufw) on Linux plus separate remote bouncer for appliances, WAFs and proxies |
| Administration | CLI (`cscli`) and optional web console | CLI, REST API and optional, separately operated web panel |

The table describes general conceptual differences and is not a statement about feature completeness relative to CrowdSec.

---

## 8. Decisions made

As of: 2026-12-18.

| # | Topic | Decision |
|---|---|---|
| 1 | License | Dual license Apache-2.0 / MIT. |
| 2 | Bouncer/enforcement | Client daemon Linux only, with `Enforcer` trait: nftables, iptables/ipset (legacy), ufw. Reverse proxy/WAF (nginx, Traefik, Envoy, Cloudflare, AWS WAF) and firewalls/appliances (OPNsense/pfSense, BSD pf, Windows firewall) are served by the separate remote bouncer (`swarmblock-bouncer`, same codebase) via their respective APIs or via pull (nginx, Traefik, Envoy, BSD pf, Windows firewall; see no. 24); it reads only the blocklist (own mTLS identity, role `bouncer`). Only the bouncer agent runs on FreeBSD and Windows. |
| 3 | Community operation | Federated: several equal community masters from different operators peer with each other; no central operator. |
| 4 | Admission of new sub-masters | At community level: vouching by an existing participant + approval by the community operator, who assigns the `operator_id`; start with low trust. Small setups alternatively join via an access master (no. 32). |
| 5 | Privacy | To peers/community: IP + scenario + time + aggregate evidence; no client IDs/host names; sender only as master/`operator_id` key; raw logs remain local; retention periods configurable (5.10). |
| 6 | Bus in the large setup | NATS JetStream (`async-nats`); Valkey streams as bus dropped. |
| 7 | KV store in the large setup | Valkey (shared counters/rate limits). |
| 8 | Minimum number of clients (`k`) | Scales with zone size (clients in status `active`) via tiers with hysteresis; on change of `k`, existing decisions are re-evaluated (5.3). `k = 1` permitted in small zones; such decisions remain intra-zone (`shareable = false`); messages without full quorum go out only as `single_source` (no. 31). |
| 9 | Log sources | Log files (incl. rotation), journald, Docker/Kubernetes container logs, syslog reception (TCP only, TLS with client certificate recommended, sender allowlist, ingest rate limit per sender; without TLS reduced trust; no UDP). |
| 10 | Time crate | `time`. |
| 11 | Admin AuthN | Local users (password + TOTP) for small setups, OIDC optional; CLI with API tokens; browser sessions with `HttpOnly`/`Secure`/`SameSite=Strict` + CSRF; OIDC with authorization code + PKCE. |
| 12 | Allowlist sources CDNs/crawlers | Automatically published vendor lists (with integrity check) + reverse/forward DNS for crawlers. |
| 13 | Community → sub-master | Always proposals only, no mandatory list. |
| 14 | UI | Optional separate web panel (React + TypeScript, Vite), in addition CLI + REST + Grafana (2.11). |
| 15 | PKI | Own internal CA per master for its clients and bouncers (classical Ed25519 certificates, no. 27); master-to-master via pinned certificate and hybrid key; no shared root CA. |
| 16 | IPv6 prefix logic | Configurable per scenario; counting by default per /64; the scenario determines whether a single address or the /64 is blocked. |
| 17 | Scenario distribution | Signed standard scenarios in the release; own scenarios are stored by the admin on the master, which distributes them signed to its clients. No hub. |
| 18 | CI platform | Woodpecker for the client packages (since 2026-12-21) and the container images (since 2026-12-22) (`.woodpecker/`); the other pipelines still run on GitHub Actions. GitHub Actions may take over the packages and images later. |
| 19 | Log tailing | `notify` + own offset tracker. |
| 20 | journald connection | `journalctl -o json --follow` as subprocess. |
| 21 | Local client state | `sqlx` (SQLite). |
| 22 | Admin authorization | Role model: `viewer`, `operator`, `admin`, each role assigned per zone or master-wide; API tokens bound to role and scope, with expiry date (5.9). |
| 23 | Share-only/receive mode | Per peer/community connection separately: sending (`send_enabled`) yes/no; receiving (`receive_mode`) `apply`/`observe`/`none`. "Share-only" is only a preset (sending = yes, receiving = `none`/`observe`). Same weight and all protective mechanisms unchanged; sending according to the rule for outgoing messages (5.3, no. 31) and according to 5.10 (5.7, 5.8, 6.4). |
| 24 | Targets without remote API | Pull endpoint + helper service: reverse proxies (nginx, Traefik, Envoy) fetch the blocklist from the remote bouncer (plugin or file/HTTP provider); BSD pf and Windows firewall are served by a read-only bouncer agent on the target host. No SSH push. The bouncer agent is the only binary for FreeBSD/Windows (2.10). |
| 25 | Storage location of CA/signing keys | Abstract key store (trait `KeyStore`). Default: encrypted file with strict file permissions (small); optionally secret manager or PKCS#11 (HSM/TPM) for large/community, PKCS#11 via `cryptoki` (2.3). |
| 26 | TLS key exchange | `rustls` 0.23 with provider `aws-lc-rs`, TLS 1.3 only, single group X25519MLKEM768 (hybrid, no classical fallback) on all own paths; only cipher suites with 256-bit keys (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`) (5.11). |
| 27 | Channel authentication | Certificates remain classical (Ed25519, `rcgen`; no Rust crate for hybrid X.509 certificates). Additionally hybrid channel binding: signature of the TLS exporter value with the hybrid key (Ed25519 + ML-DSA-65) directly after the handshake; both partial signatures must be valid; hybrid public keys are registered at enrollment or pinned for peers (5.11). |
| 28 | Signatures and parameters | All signatures at application level hybrid (AND): Ed25519 + ML-DSA-65 (NIST category 3; public key 1,952 B, signature 3,309 B); KEX X25519MLKEM768. Batching more important; hop limit limits the origin chain (6.6). |
| 29 | Crypto library | `aws-lc-rs` for everything (TLS provider, ML-KEM, ML-DSA, Ed25519); `ed25519-dalek` dropped. ML-DSA-65 via the stable module `aws_lc_rs::signature` (checked from `aws-lc-rs` 1.20 on); no `unstable` feature needed. Pin the version and check on updates. C/ASM dependency (2.8). |
| 30 | Third-party components | Own paths strict, infrastructure mandatory (PostgreSQL, Valkey: OpenSSL ≥ 3.5; NATS: Go ≥ 1.24; reverse proxy of the web panel), enforcement by configuration plus check of the negotiated group at master startup; external (browsers, cloud/appliance APIs, list downloads, OIDC) best effort (5.11). |
| 31 | Contributions of small setups | Signals/aggregates below the full quorum may go out with `send_enabled = true`, only as `single_source = true`; receivers count them only with a minimum weight (configurable); a peer/community quorum requires at least `k_peer` resp. `k_c` contributions without `single_source`. Decisions with `shareable = false` never leave the zone. Only the master derives both flags (not settable, covered by the origin signature) (5.3, 5.7, 5.8, 6.2). |
| 32 | Access master | A vouched sub-master (same binary) with role `access` accepts signals from small setups; every vouched community participant may offer one. Enrollment by self-service (OIDC login or verified e-mail; one account = one operator identity `account_id`), immediately followed by an enrollment token (single use, short-lived, bound to the account, with the fingerprints of the access-master CA, the hybrid access-master key and the hybrid community-master key, pinned), redeemed via `swarmblockctl community join --token-file <path>` or stdin (never as an argument); self-service in the portal (view/revoke keys, invalidate tokens, delete account), notification and audit entry on token issuance/redemption/key registration, number of keys per account limited at join; no manual approval, low starting trust, new keys with minimal weight until the end of a configurable waiting period. The small master generates its hybrid key pair locally; connection with the same rules as peer connections (TLS 1.3, X25519MLKEM768, hybrid channel binding, hybrid signatures); registration/join endpoint rate-limited. The access master forms its own diversity quorum across accounts (minimum `k`: at least two independent accounts, below that only `single_source = true`; ASNs/subnets only increase the weight; only self-derived ASNs, capped) and reports to the community only then, with the `operator_id` of its operator and origin signature, with signed evidence (number of independent accounts and ASNs/subnets); sub-master and access master of one operator together count as one vote per `operator_id`; the evidence is self-declared and secured only via the trust/false-alarm rate of the operator. Existing protective rules apply analogously; `send_enabled`/`receive_mode` as for all connections (2.12, 5.4, 5.8, 6.7). |
| 33 | Dry run | Read-only mode via `dry_run: bool` per client/bouncer, per zone and per master (the master switch applies to all zones/clients/bouncers; effective is the OR combination of master-global, zone switch, master client/bouncer switch and local switch). Everything runs normally (evaluation, signals, decisions, distribution, all checks), but the enforcer sets no new blocks, including no local immediate blocks (removals continue; existing blocks expire via TTL); "would block"/"would be rejected" is shown as log, metric and web panel statistics. Switching at the master only by `admin` (as hybrid-signed control information bound to the `client_id` or bouncer ID; zone switch by `admin` of the zone or master-wide), locally only by root/the privileged enforcer; log/audit, status including source in web panel/CLI/REST. On leaving, the enforcer takes over the validly signed snapshot as initial reconciliation (caps and prefix/overlap checks still effective, no rate limit) without retroactive local immediate blocks; alarm periodic while dry run is active (1.1, 2.2, 2.3, 2.7, 2.10, 2.11, 5.5, 6.3, 6.5). |
| 34 | Registration at the access master | OIDC (only with an e-mail verified by the provider) and verified e-mail remain allowed; e-mail addresses are canonicalized; known disposable e-mail domains are rejected at registration, also with OIDC (maintainable, configurable list); open enrollment tokens per account are limited, configurable. Makes cheap Sybil accounts harder without excluding real users (2.12). |
| 35 | Width of manual block overrides | `operator` may manually block only up to the prefix limit of automatic decisions (/24 or /64); `admin` may set wider prefixes (`override_class = admin_wide`), only with an audit entry and mandatory reason, floor, mandatory TTL and cap (no. 46). Never-block and allowlist always apply (the enforcer's gap cutting, no. 47; 5.6, 2.2). |
| 36 | ASN in the community quorum | Different `operator_id` values are mandatory; ASN diversity is not a mandatory criterion but only increases the weight, and only for ASNs that the receiver derives itself from the connection IP or verified origin data (the access master's self-declaration does not count), capped per vote. Legitimate operators at the same hoster can form a quorum (5.8). |
| 37 | Trust gain of clients | Only confirmations from another subnet (/24 resp. /48) or another ASN than the confirmed client count (configurably stricter: both). Reinforcement only with another operator (different `operator_id`), capped per confirming source; another zone of the same operator counts as within the zone. Trust grows in single-operator zones only with clients in different subnets (5.4). |
| 38 | Join confirmation | No mandatory confirmation of new keys in the web account; protection via a one-time, short-lived token, notification of the holder and self-service revocation; new keys start with minimal weight and receive the account trust only after a configurable waiting period (2.12, 6.7). |
| 39 | Dry run for bouncers | Dry run applies also to remote bouncers and bouncer agents, with the same logic as for clients: local switch, signed switch per bouncer (bound to the bouncer ID), zone and master switch, OR combination. Master switch per bouncer only for registered remote bouncers; bouncer agents only locally, pull consumers without their own switch. Nothing new in firewalls/WAFs, report "would block"; with dry run effective, the remote bouncer delivers no new block entries via the pull endpoint (enforcement at the remote bouncer; 2.10, 6.5). |
| 40 | Forwarding from dry-run setups | Signals and decisions from dry-run setups are forwarded normally to peers/community and count in full; dry run affects only local enforcement (2.3, 5.5). |
| 41 | Zone-level dry-run switch | Additional signed switch per zone (only `admin` of the zone or master-wide, audited); thus four OR-combined sources: local, per client/bouncer, per zone, master-global (2.3, 5.9, 6.3). |
| 42 | Entering dry run | Blocks already set remain and expire via TTL; removals continue to take effect (2.2, 5.5). |
| 43 | Time limit of dry run | Optionally time-limited: expiry time when switching on (part of the signed control information or local); without a deadline, unlimited with a periodic alarm; optional configurable maximum duration (default: off). Checked against monotonic or signed master time. After expiry, enforcement resumes (initial reconciliation; without a valid snapshot, the last validly signed state, plus alarm; 2.2, 5.5). |
| 44 | Expiry of `valid_until` in dry run | With expired signed dry-run information and an unreachable master, the client/bouncer remains in dry run and raises an alarm, also to master-wide `admin`/operators; only the deliberately set time limit or maximum duration ends dry run, not the expiry of signature validity (2.2, 2.7, 3). |
| 45 | Forwarding of manual blocks | Wide admin blocks (wider than /24 resp. /64): always `shareable = false`, never leave the master. Manual blocks up to /24 resp. /64: with `send_enabled` only with `single_source = true`. Receivers generally reject foreign decisions wider than /24 resp. /64 (5.3, 5.7, 6.4). |
| 46 | Limits for admin blocks | Exception only with hybrid-signed `override_class = admin_wide` and `audit_id`, checked by the enforcer/bouncer agent itself (no IPC flag). Floor default /16 (IPv4) resp. /32 (IPv6), configurable only narrower; configurable cap on the number of wide blocks; mandatory TTL with cap (2.2, 2.10, 5.6, 6.2). |
| 47 | Overlap with never-block/allowlist | Cut out the gap: the enforcer/bouncer splits the prefix and blocks all sub-prefixes except the protected addresses; sub-prefixes count against the caps. The master checks manual blocks at creation against the global/zonal allowlist and never-block entries and shows the cut-out ranges; the enforcer/bouncer report splits/rejections to the master (metric/status). Never-block for remote bouncers: master allowlist plus configured operator addresses (2.2, 2.10, 5.6). |

Further concept decisions: local immediate block of the client (1.3, 2.2, 5.5), multiple zones per master (1.1, 6.3), client approval `pending` → `active` / `suspended` (5.2, 6.3), optional web panel (2.11), dry run (no. 33, 39–44).

No open points.

---

## 9. Deliberate non-goals of this document

- No schedule, no roadmap, no business/pricing aspects.
- No detailed protocol or schema specification (follows before implementation).
- No fixing of parameter values (thresholds, TTLs, weights); the numbers given are examples.

---

## 10. Verification of crate and package names

Confirmed as existing via the crates.io API on 2026-12-18 (excerpt of the main crates, each the latest stable version at the time of checking):

`tokio` 1.54, `axum` 0.8, `tonic` 0.14, `tonic-health` 0.14, `rustls` 0.23 (0.23.49 with features `aws-lc-rs` and `prefer-post-quantum`), `prost` 0.14, `serde` 1.0, `sqlx` 0.9, `notify` 9.0, `aws-lc-rs` 1.20, `tracing` 0.1, `opentelemetry` 0.33, `metrics` 0.25, `metrics-exporter-prometheus` 0.19, `governor` 0.10, `moka` 0.12, `ipnet` 2.12, `iprange` 0.6, `rustables` 0.9, `nftables` 0.6, `async-nats` 0.53, `redis` 1.8, `rcgen` 0.14, `arc-swap` 1.9, `figment` 0.10, `clap` 4.6, `thiserror` 2.0, `anyhow` 1.0, `proptest` 1.12, `cargo-deny` 0.22, `tower` 0.5, `hickory-resolver` 0.26, `blake3` 1.8, `bollard` 0.22, `kube` 5.3, `totp-rs` 6.0, `argon2` 0.6, `syslog_loose` 0.24, `openidconnect` 4.1, `utoipa` 6.0, `time` 0.3, `cryptoki` 0.12.

Confirmed as existing via the npm registry (`curl -s https://registry.npmjs.org/<package>`, without installation) on 2026-12-18 (in each case `latest`): `react` 19.3, `typescript` 7.1, `vite` 8.4, `@tanstack/react-query` 5.108, `react-router` 8.5, `recharts` 3.11, `echarts` 6.1, `openapi-typescript` 7.13, `openapi-fetch` 0.17, `vitest` 5.1, `@playwright/test` 1.66, `eslint` 10.17.

Not checked via the API; named from general familiarity and to be verified before use: `tracing-opentelemetry`, `opentelemetry-otlp`, `tower-http`, `tokio-cron-scheduler`, `maxminddb`, `if-addrs`, `regex`, `serde_json`, `toml`, `rustls-pki-types`, `testcontainers`, `criterion`, `cargo-fuzz`, `cargo-nextest`, `cargo-audit`, `cargo-deb`, `cargo-generate-rpm`, `cargo-zigbuild`, `cross`, `async-trait`.
