English | [Deutsch](../de/ARCHITECTURE.md)

# swarmblock – Architecture: how it works

This document describes the **implemented** state. What is only in the concept ([TECH_STACK.md](TECH_STACK.md)) is listed in [STATUS.md](STATUS.md). The diagrams are given as Mermaid (renders on GitHub/GitLab) and as an ASCII fallback.

Contents:

1. [Terms](#1-terms)
2. [Components and data flows](#2-components-and-data-flows)
3. [Enrollment](#3-enrollment)
4. [Detection, signal, quorum, decision, distribution, enforcer](#4-detection-signal-quorum-decision-distribution-enforcer)
5. [Federation (peers)](#5-federation-peers)
6. [Trust and security model](#6-trust-and-security-model)
7. [Access master and access portal](#7-access-master-and-access-portal)

---

## 1. Terms

| Term | Meaning |
|---|---|
| Zone | Logical group of clients/bouncers of a master, with its own policy, its own quorum and its own allowlist. `swarmblock-master init` creates the zone `default`. |
| Signal | Message signed by the client: "IP X has triggered scenario S" (generated from log lines). |
| Decision | Decision generated and signed by the master (block/allow) for an IP prefix, with TTL, score and origin (`local`, `peer`, `manual`). |
| Blocklist | Snapshot signed by the master plus deltas of the active decisions of a zone. |
| Control frame | Control information signed by the master (dry-run state of master, zone and target). |
| Enforcer | Privileged process of the client; enforces the blocklist in the firewall. |
| Daemon | Unprivileged process of the client: log sources, detection, connection to the master. |
| Bouncer | Remote bouncer: transfers the blocklist into external systems (Cloudflare, AWS WAF, OPNsense). |
| Peer | Other master with bilateral trust (mutual pinning of CA and hybrid key). |

---

## 2. Components and data flows

### 2.1 Overview (Mermaid)

```mermaid
flowchart LR
    subgraph Host["Linux host (client)"]
        LOG["Log sources<br/>(files, journald, syslog TCP)"]
        DAEMON["swarmblock-client daemon<br/>(unprivileged)"]
        ENF["swarmblock-client enforcer<br/>(CAP_NET_ADMIN)"]
        FW["nftables / ipset / ufw"]
        LOG --> DAEMON
        DAEMON -- "IPC (Unix socket):<br/>immediate block, signed master messages" --> ENF
        ENF --> FW
    end

    subgraph M["Master"]
        GRPC["gRPC listener :7443<br/>(strict mTLS, PQ channel binding)"]
        ENR["Enrollment listener :7444<br/>(TLS, token, channel binding)"]
        EVAL["Scoring: ScoreBoard,<br/>quorum, trust, policy"]
        DB[("SQLite master.db")]
        KS[("Keystore<br/>CA, signing key, TLS keys")]
        API["Admin REST API :8443<br/>(TLS, API token / panel session)"]
        MET["Metrics/health :9464"]
        PEERL["Peer listener :7445<br/>(optional)"]
        GRPC --> EVAL --> DB
        ENR --> DB
        API --> DB
        EVAL -.-> KS
    end

    DAEMON -- "1. PushSignals (signed batches)" --> GRPC
    GRPC -- "2. Subscribe: signed snapshots/deltas/control" --> DAEMON
    DAEMON -. "once: enroll" .-> ENR

    subgraph B["Remote bouncer"]
        BR["swarmblock-bouncer run"]
        PULL["Pull endpoint (HTTPS, bearer token)"]
        BR --> PULL
    end
    BR -- "Subscribe like a client" --> GRPC
    BR --> CF["Cloudflare list"]
    BR --> WAF["AWS WAF IPSets"]
    BR --> OPN["OPNsense alias"]
    PROXY["Reverse proxy / consumers"] -- "GET /v1/snapshot, /v1/deltas, /v1/blocklist.txt" --> PULL

    CTL["swarmblockctl"] -- "REST + pinned CA" --> API
    PANEL["Web panel (SPA)"] -- "/api/v1" --> API
    PROM["Prometheus"] --> MET

    M2["Peer master"] <-- "PeerEnvelope stream<br/>(mTLS, PQ, hybrid signatures)" --> PEERL
```

### 2.2 Overview (ASCII fallback)

```
 Linux host (client)                                   Master
+--------------------------------------+     +--------------------------------------------+
| Log sources (file/journald/syslog)   |     |  :7444 Enrollment (TLS, one-time token)    |
|        |                             |     |  :7443 gRPC strict mTLS (clients/bouncers) |
|        v                             |     |  :8443 Admin REST (TLS, token/session) <---+--- swarmblockctl
|  swarmblock-client daemon (unpriv.)  |     |  :9464 /metrics, /healthz                  |<-- Prometheus
|     |  Detection -> signal outbox    | (1) |  :7445 Peer listener (optional) <----------+--- other master
|     +--------- PushSignals ----------+---->|      |                                     |
|     |                                | (2) |      v                                     |
|     +<-------- Subscribe: snapshots, +-----+  Scoring (ScoreBoard, quorum, trust)       |
|     |          deltas, Control-Frames|     |      |                                     |
|     v  IPC (Unix socket)             |     |      v                                     |
|  swarmblock-client enforcer (CAP_    |     |  SQLite (master.db) + keystore (CA,        |
|  NET_ADMIN, checks signatures itself)|     |  master signing key, TLS key)              |
|     v                                |     +--------------------------------------------+
|  nftables / ipset / ufw              |                      ^ Subscribe (like a client)
+--------------------------------------+                      |
                                            +-----------------+----------------+
                                            | swarmblock-bouncer run           |
                                            |  -> Cloudflare / AWS WAF /       |
                                            |     OPNsense                     |
                                            |  -> Pull endpoint (HTTPS) <------+--- reverse proxies
                                            +----------------------------------+
```

### 2.3 Data flows in detail

| Path | Direction | Transport | Content |
|---|---|---|---|
| Signals | Client daemon → master (`:7443`) | gRPC, mTLS, TLS 1.3 only X25519MLKEM768, channel binding | `SignalBatch` (hybrid-signed, with `batch_id`; replay protection) |
| Blocklist | Master → client daemon → enforcer | gRPC server stream `Subscribe`, then IPC | signed `BlocklistSnapshot`, `BlocklistDelta`, `ControlInfo`; the daemon passes them on **unchanged** to the enforcer, which checks them itself |
| Heartbeat | Client/bouncer → master | gRPC | liveness signal (`last_seen`); a client adds the enforcer report (section 2.4) |
| Blocklist → external | Master → bouncer → Cloudflare/AWS WAF/OPNsense | gRPC, then HTTPS APIs of the targets | target set from the checked blocklist |
| Pull | Consumer → bouncer (pull endpoint) | HTTPS, TLS 1.3 only X25519MLKEM768, bearer token | `/v1/snapshot` (signed), `/v1/deltas?from=N` (signed), `/v1/blocklist.txt` (text, CIDR per line, unsigned) |
| Administration | `swarmblockctl` / panel → master (`:8443`) | HTTPS (REST, `/api/v1`), TLS 1.3 only X25519MLKEM768 | zones, policies, clients, decisions, allowlists, peers, API tokens, users, audit |
| Federation | Master ↔ master (`:7445`) | gRPC stream, mTLS (client certificate required), PQ, channel binding | hybrid-signed `PeerEnvelope` with decisions (hop chain) |
| Metrics | Prometheus → master (`:9464`) | HTTP (optional bearer token) | `/metrics`, `/healthz` |

Addresses are the values of the example configuration; all listeners are configurable.

---

### 2.4 Enforcer report in the heartbeat

With each heartbeat the client daemon fetches the status from its enforcer over the local socket (one local request,
timeout 5 s) and attaches an `EnforcerReport` to `HeartbeatRequest.report`. The message carries:

* the report time (client clock),
* operator-relevant counters: the cumulative counters of the enforcer and the current values at the last
  reconciliation (`forwards_accepted` is left out),
* state: backend name, dry run in effect, list version, fallback active, list expired,
* at most 20 recent cases, oldest first: kind (`cut`, `rejected_budget`, `rejected_wide_limit`,
  `immediate_rejected_protected`, `immediate_rejected_limit`, `would_block`), target prefix, decision ID (if the case
  belongs to a decision) and time.

If the enforcer does not answer in time, the heartbeat is sent without report and with
`enforcer_unreachable = true`. There is no extra traffic: the report only rides on the heartbeat that is sent anyway.
An empty request stays valid, so older clients and bouncers are unaffected.

The enforcer keeps its cases in a bounded in-memory ring buffer of 20 entries (`CaseRing`). It records a cut, a
rejection at the reconciliation or a would-block entry once, when it first appears, and every immediate block
rejection or dry-run immediate block when it happens.

Master side:

* **Validation (strict):** a report is dropped as a whole if a section is missing, the backend name is empty, longer
  than 32 bytes or not printable ASCII, there are more than 20 cases, a case kind is unknown, a prefix does not parse,
  is not canonical or has a wrong length, a decision ID is not 16 bytes (or empty), or a time is implausible (report
  time more than 24 h behind or 5 min ahead of the master clock; case time more than 5 min ahead of the report or more
  than 366 days behind it). Each drop is counted per zone and reason in `swarmblock_enforcer_reports_dropped_total`.
  The heartbeat succeeds in all cases.
* **Case time (lenient):** a case whose time is implausible (more than 5 min ahead of the report or more than 366
  days behind it) is skipped, and the rest of the report is kept. Skipped cases are counted in
  `swarmblock_enforcer_cases_skipped_total{zone, reason}`.
* **Request size:** a heartbeat request larger than 16 KiB is rejected before its message is decoded, with gRPC status
  `RESOURCE_EXHAUSTED`, and counted in `swarmblock_heartbeat_rejected_total{reason="too_large"}`. The limit is applied
  by a wrapper around the client service, only to the `Heartbeat` method; a legitimate report is well below 2 KiB.
* **Storage:** the latest valid report per client, in memory only. A valid report replaces the previous one; the
  unreachable flag comes from the last heartbeat. After a master restart, the report is absent until the next heartbeat
  with a report (limitation: no persisted last-seen summary). The state of a suspended or removed client is dropped.
* **Alarms:** six conditions, written as audit entries (`alarm.<condition>`, actor `system`) and counted in
  `swarmblock_enforcer_alarms_total{zone, condition}`; at most once per client and condition within one hour.
  * `enforcer_unreachable`: the heartbeat says the enforcer did not answer.
  * `list_expired_or_fallback`: the signed list has expired, or the fallback state is enforced.
  * `rejected_entries`: entries were rejected at the last reconciliation (sub-prefix budget or limit for broad blocks).
  * `dry_run_unrequested`: dry run is active on the client, but the master requests none. The master request is
    the OR of the master-wide, zone and client switches, each only while its expiry is in the future. A local
    `dry_run = true` in `enforcer.toml` therefore raises this alarm. Dry run caused only by the start-up wait
    (`awaiting-control`) does not count.
  * `enforcer_awaiting_control`: the client has been in `awaiting-control` for more than 15 minutes, counted from the
    first report that showed it. A report without that source resets it.
  * `enforcer_report_invalid`: five dropped reports in a row. A valid report resets the count; heartbeats without a
    report do not.
* **Metrics:** per zone (`swarmblock_enforcer_reports_total`, `swarmblock_enforcer_reports_dropped_total`,
  `swarmblock_enforcer_cases_skipped_total`, `swarmblock_enforcer_alarms_total`) and `swarmblock_heartbeat_rejected_total`
  without zone, because the request is rejected before the client is known. No client IDs or addresses as labels.
* **Visibility:** the REST API returns `enforcer_report` and `enforcer_unreachable` on the client list only for role
  `operator` and above, the same role that sees the client's address. Viewers get neither report nor cases. The panel
  (Clients page) and `swarmblockctl client show` use the same data.

Privacy (ADR-0013): the report contains no host names, no logs and no client addresses other than the case targets.

## 3. Enrollment

A new client (or remote bouncer) initially knows only a **one-time token**. The token (`swbe1.…`) contains: one-time secret, zone, fingerprint of the master CA, key ID of the master's hybrid key, and the public enrollment endpoint (`enroll_public_endpoint`). The master stores only the hash of the token.

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant M as Master (enrollment :7444)
    participant C as Client (swarmblock-client enroll, root)

    Admin->>M: token create --zone Z --kind client --ttl 15m
    M-->>Admin: swbe1.… (only hash stored, bound to zone/kind/expiry)
    Admin->>C: token out-of-band (file or stdin)
    C->>C: generate hybrid key pair (Ed25519+ML-DSA-65) and<br/>Ed25519 TLS key + CSR locally
    C->>M: TLS 1.3 (X25519MLKEM768), CA pinning by fingerprint from the token
    M-->>C: server certificate + hybrid channel binding (signature over TLS exporter)
    C->>C: check channel binding; check master key against master_key_id from the token
    C->>M: Enroll(token secret, CSR, hybrid public key, proof of possession)
    M->>M: rate limit per IP, sizes, key == bound key,<br/>proof (CTX_ENROLL), not revoked/duplicate, CSR check,<br/>redeem token atomically
    M-->>C: client ID (generated server-side), certificate, CA, status pending
    C->>C: store only now: key 0600 under state_dir/keys,<br/>pinned values in state.db, master.pub (owned by root)
    Admin->>M: client approve --zone Z <client-id>
    M-->>Admin: status active
    C->>M: afterwards: mTLS connection on :7443 (signals/subscribe)
```

ASCII fallback:

```
Admin        Master (:7444)                         Client (enroll, root)
  | token create (zone, kind, ttl)                        |
  |------------>|                                         |
  |<-- swbe1.… -|                                         |
  |------------------ token out-of-band ----------------->|
  |             |                    generate keys + CSR locally
  |             |<---- TLS 1.3 (PQ), CA pin (token) ------|
  |             |----- certificate + channel binding ---->|
  |             |          check binding + master_key_id  |
  |             |<---- Enroll(Token, CSR, PubKey, Proof) -|
  |             | limits, proof, redeem token (atomic)    |
  |             |----- client ID, certificate, pending -->|
  |             |                    store only now       |
  | client approve                                        |
  |------------>| status = active                         |
  |             |<=== mTLS :7443 (signals/subscribe) ====>|
```

Important properties (from `crates/swarmblock-client/src/enroll.rs`,
`crates/swarmblock-master/src/enroll.rs`, `crates/swarmblock-core/src/enroll_token.rs`):

- The CA from the response is only adopted if its fingerprint matches the token.
- Private keys never leave the client; the master only issues the certificate.
- On any error, only generic messages are returned externally; details are in the master log.
- After enrollment, a client is `pending` until an administrator approves it.
- The remote bouncer goes through the same procedure (`swarmblock-bouncer enroll`, token with `--kind bouncer`); pinned values are stored under `state_dir/pinned`.

---

## 4. Detection, signal, quorum, decision, distribution, enforcer

```mermaid
sequenceDiagram
    autonumber
    participant L as Log source
    participant D as Client daemon
    participant E as Client enforcer
    participant M as Master
    participant O as Other clients of the same zone
    participant B as Remote bouncer

    L->>D: log line
    D->>D: signed scenario package: anchored regex, group ip,<br/>discard never-block/allowlist, leaky bucket per scenario
    alt unambiguous attack (scenario unambiguous) and limit not exceeded
        D->>E: immediate block (typed single address, short TTL, local only)
        E->>E: check: never-block, allowlist, limits, dry run
        E->>E: entry in nft set/ipset (this host only)
    end
    D->>D: signal into persistent outbox
    D->>M: PushSignals(SignalBatch, hybrid-signed, batch_id)
    M->>M: identity from certificate, rate/verification-cost limits, replay,<br/>signature, signal validation (time window, allowlist, protection of own IPs)
    M->>M: ScoreBoard: dedup, score weighted by trust,<br/>diversity (quorum k, hysteresis), threshold T_local, block scope
    M->>M: Decision (TTL with backoff), trust adjustment
    M->>M: create and hybrid-sign snapshot/delta
    M-->>D: Subscribe stream: delta
    M-->>O: Subscribe stream: delta
    M-->>B: Subscribe stream: delta
    D->>E: signed message unchanged (IPC)
    E->>E: own check: key, signature, zone, version (rollback),<br/>valid_until; own never-block set, allowlist, limits, dry run
    E->>E: idempotent reconciliation of the firewall set
    E-->>D: Applied -> cursor advanced
    B->>B: same checks, reconcile target set in Cloudflare/AWS WAF/OPNsense
```

ASCII fallback:

```
Log line
  |
  v
Daemon: scenario regex (anchored, group "ip") -> filter never-block/allowlist
  |   -> leaky bucket per scenario
  |   +-- unambiguous attack & under limit --> enforcer: immediate block (this host only, short TTL)
  v
Outbox (persistent) --PushSignals (signed, batch_id)--> master
                                                           |
                      identity, limits, replay, signature  |
                      dedup, score*trust, quorum k,        |
                      T_local, block scope                 v
                                                      Decision (TTL, backoff)
                                                           |
                                          snapshot/delta, hybrid-signed
                                                           |
              +--------------------------+-----------------+----------------+
              v                          v                                  v
         Client A (daemon)          Client B ...                      Remote bouncer
              | unchanged (IPC)                                             |
              v                                                             v
         Enforcer: checks ITSELF (key, signature, zone,        Cloudflare / AWS WAF /
         version, valid_until, never-block, allowlist, limits,       OPNsense
         dry run) -> nft set/ipset/ufw
```

Details:

- **Sources** (`crates/swarmblock-client/src/source/`): files (tailer with rotation/truncation detection and persistent offsets), journald (via `journalctl` with an absolute path), syslog (TCP, sender allowlist; TLS optional, with client certificates), and container logs from Docker, Kubernetes and CRI (`docker.rs`, `kubernetes.rs`, `cri.rs`; the Docker reader runs as its own service, `swarmblock-docker-reader`).
- **Scenarios** (`scenario.rs`): TOML, signed by the master key as a package (`scenario_package`), with version rollback protection. Patterns must be anchored (`^…$`); the IP comes only from the group `ip`. Lines containing control characters are discarded.
- **XFF**: only if the direct peer is a configured trusted proxy (read from right to left).
- **Immediate block** (`[immediate]`): only for scenarios with `unambiguous = true`, only on the host that detected the attack, with a TTL and count limit. The enforcer additionally caps TTL, rate and count, and in dry run it adds no new entries.
- **Scoring** (`crates/swarmblock-core/src/scoring.rs`): observations within the window with time decay (half-life per scenario), a cap per client, weighting by trust, dedup buckets; quorum `k` from the number of active clients (tiers `k_tiers`, with hysteresis); `confidence` from independence groups (same subnet); IPv6 is aggregated to `/64`; TTL grows exponentially on repetition (`backoff_factor`) up to `ttl_max_secs`. These parameters are in the zone policy (`swarmblockctl zone policy get/set`).
- **Distribution**: the master creates snapshots and deltas and hybrid-signs them. The internal bus (`DecisionBus`) is in-process (broadcast per zone).
  If the master is unreachable, the blocks of the last valid list stay in force until each block's own expiry, also after the list's `valid_until` has passed and after a restart or reboot (ADR-0025). They are stored as `blocklist-entries.json` in the enforcer's state directory, together with the master's dry-run state. After a reboot they are enforced without a control frame only if that state was not dry run and local dry run is off; otherwise the fail-safe dry run applies. Immediate blocks and blocks of a new list wait for a control frame after a reboot in any case. A dry run that the master switched on while the enforcer was offline cannot be known after a reboot.
- **Manual decisions** (`swarmblockctl decision block/allow/remove`) go through the same distribution; wide prefixes only for `admin`, with a reason, and with TTL and count limits.

---

## 5. Federation (peers)

Peering connects two masters **without a shared CA**. Each master imports the other's *peer offer* (`swarmblock-master peer export` → `swarmblockctl peer add`). The offer is public (master ID, endpoint, CA certificate, hybrid public key, fingerprints); its authenticity is ensured by comparing the fingerprints out of band.

```mermaid
sequenceDiagram
    autonumber
    participant A as Master A (smaller master_id: initiates)
    participant B as Master B (accepts)

    Note over A,B: Both have imported the other's peer offer (pinning)
    A->>B: TLS 1.3 X25519MLKEM768, client certificate A, channel binding (strict)
    B->>B: only a pinned, enabled, non-revoked peer; certificate from the CA<br/>pinned for A; role/modes from the peer table
    A->>B: stream of Signed(PeerEnvelope): sequence number, window, decision(s)
    B->>B: (a) peer status, receive_mode=none -> discard<br/>(b) limits, size, key_id, hop limit<br/>(c) replay (sequence, valid_from/until)<br/>(d) envelope signature (Ed25519 + ML-DSA-65) -> persist sequence
    B->>B: origin: check origin signature and hop chain;<br/>accept policy (scenarios, score, TTL, minimum trust, target zones);<br/>protection of own addresses/allowlist
    B->>B: quorum at peer level per (zone, target): k_peer independent votes,<br/>sum >= t_peer; source limits per peer
    alt receive_mode = apply and quorum met
        B->>B: adopt decision (source=peer), distribute to clients of the zone
    else receive_mode = observe
        B->>B: only store/display, never distribute
    else receive_mode = none
        B->>B: discarded immediately
    end
    opt Forwarding (forward_policy, send_enabled)
        B->>B: append hop (add_hop), check hop limit,<br/>never to peers in the chain or to the involved senders
    end
```

ASCII fallback:

```
Master A (smaller master_id)                  Master B
  | --- mTLS, PQ, channel binding (strict) -----> |  only pinned, active peers
  | --- Signed(PeerEnvelope{Seq, window, Decision}) -->
  |                                               | (a) peer/mode  (b) limits, hop limit
  |                                               | (c) replay     (d) signature -> store seq
  |                                               | origin signature + hop chain, accept_policy,
  |                                               | protection of own addresses
  |                                               | quorum per (zone, target): k_peer votes,
  |                                               |   sum >= t_peer, source limits
  |                                               +--> apply:   Decision (source=peer) -> clients
  |                                               +--> observe: only store/display
  |                                               +--> none:    discarded
  |                                               | forward: add_hop, hop limit, never back
```

Details (from `crates/swarmblock-master/src/peer/`):

- **Who connects?** The side with the lexicographically smaller `master_id` dials in (backoff with jitter); the other side only accepts. Exactly one stream per peer pair.
- **Sending**: only own decisions with `action = block` and `shareable = true`, and only to peers with `send_enabled`. Narrow manual blocks (up to /24 or /64) are sent out with `single_source = true`, since they have no diversity quorum; wide admin blocks (`admin_wide`) never leave the master. Adopted foreign decisions are only passed on according to `forward_policy`.
- **Receive modes** `apply` / `observe` / `none` (import default: `none`, no sending, role `peer`, trust `untrusted`).
- **Accept policy** (`--accept-policy`, JSON): `scenarios`, `max_ttl_secs`, `min_score`, `min_trust_level`, `target_zones`. Without an entry, nothing is accepted.
- **Forward policy** (`--forward-policy`, JSON): `only_local`, `min_score`, `scenarios`, `max_ttl_secs`.
- **Quorum at peer level** (zone policy, section `peer`): `k_peer` (default 2), `t_peer`, `single_source_weight`, `window_secs`, `max_ttl_secs`, `include_local_score`. A vote is the origin (`operator_id`, otherwise master ID); contributions from the same operator or sender count as **one** vote. `single_source` contributions never count toward `k_peer`. With `community_counts_as_quorum = true` (boolean, default `false`, in the same section), a community block counts as a full quorum on its own if the sender has role `upstream_community`, the origin equals the sender (not relayed, no provenance hops), the decision is not `single_source`, the source is community, the action is block, and the sender's trust `base_weight` is at least `t_peer`. The accept policy and never-block still apply (see [SETUP section 10](SETUP.md#10-peering-two-masters)).
- **Source limits** per peer: `source_max_new_per_hour`, `source_max_covered` (overridable per peer via `--rate-limits`).
- **Trust feedback**: deduction for locally discarded/removed peer decisions, increase only on local confirmation (configuration `[peer]`: `trust_penalty`, `trust_gain`, `trust_floor`, `trust_cap`).
- **Abuse protection**: if a peer sends 50 invalid messages (signature, check or format errors) within 10 minutes, the master disconnects it, blocks reconnection for 30 minutes, deducts trust once and raises an alarm (audit `peer.abuse_disconnect`). The values are fixed constants, not configuration. Only what the sending peer is responsible for counts: envelope signature and key, malformed or oversized messages, and invalid bodies of decisions whose origin is the sender itself. An invalid body with a foreign origin counts too, unless its provenance chain verifies and ends at the sender: then the origin signed it and the failure is the origin's (`relayed_invalid`, not counted). A chain with a signing key this master does not know is not counted either (`unknown_origin` or `unknown_hop`): this master may simply not know the origin's key, for example for a community decision relayed without a community pin, so the failure cannot be pinned on the sender; counting would not protect anything, because a sender could make the body valid and get the uncounted `unknown_origin` anyway, and the per-peer message and verify budgets limit that case. A chain with known keys that fails (wrong signature, wrong origin identity, broken chain) or a valid chain whose last hop is not the sender counts. Hop-limit failures and time-tolerance failures do not count. A threshold reached by the last message of a session is executed at the end of that session, exactly once.
- **Emergency stop**: `swarmblockctl peer withdraw <id>` withdraws all decisions adopted from this peer; `disable` disconnects streams; `remove` puts the key on the revocation list.
- **Revocation to peers**: if the master removes one of its own shared decisions (admin remove, allow override, allowlist change or cutting out), the retraction is sent signed to the peers with `send_enabled`. This also applies to shared manual blocks. The revocation is persisted before the decision is removed (fail-closed). For an allowlist change the removal and the storing of the parts take place in one transaction; a decision whose revocation or replacement fails stays unchanged, is audited (`allowlist.adjust_decision_failed`) and is counted in `decisions_failed`.
- **Community disputes** (counter-evidence against community decisions): a dispute is signed and carries the field `automatic`, which only the sub-master sets on a hit against its local allowlist, allow list or own clients. Automatic disputes are stored and displayed, but pause nothing, do not count toward the quorum and cost no trust. Automatic disputes have their own hourly budget per operator (same limit as manual disputes), so they never use up the manual budget; a hint whose send fails is retried on the next hit. Manual disputes, including those with a reason such as `allowlisted`, pause distribution and count toward the quorum; a false manual dispute costs trust once the decision is later independently confirmed. A manual quorum withdraws an unconfirmed decision and penalizes the contributors. If the decision is already confirmed, the quorum does not withdraw it: the community master marks it `review_needed`, raises an alarm and writes `community.dispute_review`, and the admin decides on withdrawal without a trust deduction.
- **Not yet finished**: revocation of certificates and keys to peers (decision revocations are implemented). See [STATUS.md](STATUS.md), sections 2 and 3.

---

## 6. Trust and security model

### 6.1 Post-quantum hybrid

| Layer | Method | Location |
|---|---|---|
| Key exchange (TLS) | TLS 1.3, **exclusively `X25519MLKEM768`**, cipher suites AES-256-GCM/ChaCha20-Poly1305, no session resumption | `swarmblock-core/src/tls.rs` (`crypto_provider`); applies to Swarmblock's own paths: data path, enrollment, admin API, peering, pull endpoint and `swarmblockctl` |
| Signatures | **hybrid: Ed25519 AND ML-DSA-65**, both must be valid; domain separation through a context label per message type | `swarmblock-core/src/crypto.rs` |
| Certificates | classical (Ed25519, rcgen), internal CA per master; PQ protection of authentication through the channel binding | `swarmblock-core/src/pki.rs` |
| Channel binding | Both sides hybrid-sign over the TLS exporter value, role and certificate fingerprint (`Strict` mode: against the pinned hybrid key) | `swarmblock-core/src/channel_binding.rs` |
| Syslog senders (client `[sources.syslog]`) | TLS 1.3, `X25519MLKEM768` preferred, classical `X25519` as fallback; only `X25519MLKEM768` with `tls_pq_only = true` | `swarmblock-client/src/source/syslog.rs` (`build_tls_config`) |
| Access portal for browsers (HTTPS) | TLS 1.3, `X25519MLKEM768` preferred, fallback `X25519`, P-256, P-384 (browsers do not all offer hybrid key exchange) | `swarmblock-master/src/access/portal/listener.rs`, `swarmblock-core/src/tls.rs` (`portal_server_config`) |
| SMTP relay (sign-in links) | `X25519MLKEM768` preferred, classical groups remain as fallback | `swarmblock-master/src/access/portal/mail.rs` |
| OIDC providers | `X25519MLKEM768` preferred, fallback `X25519`, P-256, P-384; best effort, the provider decides | `swarmblock-master/src/access/portal/oidc.rs` |

Swarmblock's own paths (first row) never fall back to a classical key exchange. The external paths above prefer `X25519MLKEM768` and fall back to classical groups, because the other side may not offer hybrid key exchange.

Context labels (`CTX_*`) are unique per message type (signal batch, decision origin, hop, snapshot, delta, ControlInfo, PeerEnvelope, enroll proof, scenario set, channel binding, revocation). A test enforces uniqueness, so that signatures cannot be used across message types.

### 6.2 Who trusts whom

```
Master CA (per master)  --issues-->  client/bouncer certificates (default 7 days)
Master signing key (hybrid) --signs--> blocklists, control frames, scenario packages
Client/bouncer pin: master CA (fingerprint from token) + hybrid master key (key ID from token)
Masters pin each other as peers: CA + hybrid key per peer (no shared CA)
Enforcer pins: master.pub (file owned by root), not the daemon
```

### 6.3 Privilege separation daemon/enforcer

- **Daemon** (`swarmblock` user, no capabilities, `RestrictAddressFamilies=AF_INET AF_INET6
  AF_UNIX`): parses logs, talks to the master. A failure here does not lead to root privileges.
- **Enforcer** (`CAP_NET_ADMIN`, only `AF_UNIX AF_NETLINK`, no IP network): accepts via the Unix socket only typed single addresses (immediate blocks) and **signed master messages passed on unchanged**. It checks key, signature, zone and version **itself**, and computes the blocking set using **its own** never-block set and allowlist. There is no flag that weakens checks. The socket is 0660 with an `SO_PEERCRED` check against `ipc.peer_uid`/`peer_gid`.
- Config and key files of the enforcer (`enforcer.toml`, `master.pub`) are rejected if they are symlinks, group- or world-writable, not owned by root or the enforcer, or owned by the IPC peer UID (daemon user). That is why `enroll` must run as root.

### 6.4 Rollback protection

- Blocklists carry a monotonic version; snapshots/deltas with an old version are discarded. The enforcer persists the last accepted version (`state_dir`, default `/var/lib/swarmblock-enforcer`), so that the protection survives restarts.
- The bouncer keeps a version file in its state directory; `run --reset-rollback-state` resets it deliberately (e.g. after a reset of the master).
- Scenario packages carry a monotonic `version` (pinned in `state.db`).
- Peer envelopes carry persisted, monotonic sequence numbers; signatures are checked before the sequence is persisted.
- `valid_until` limits every blocklist/control frame in time (default 1 h).

### 6.5 Dry run

Dry run (introduction phase): scoring and distribution continue unchanged; clients/bouncers do not enforce **any new blocks**.

- **The effective state is the logical OR of**: the local switch (`dry_run` in `enforcer.toml` or `bouncer.toml`), the master switch (`master dry-run`), the zone switch (`zone dry-run`) and the client/bouncer switch (`client dry-run`, bound to the client ID).
- Master, zone and target switches travel as a hybrid-signed **control frame** (with version, `valid_until`, optionally `until` per switch). The local switch exists only in the file and can only be changed by root.
- **Fail-safe**: as long as no valid control frame has ever been accepted, dry run applies (`AwaitingControl`). A freshly started client therefore blocks nothing before the master has communicated its state in signed form.
- When `valid_until` of the control frame expires, the last valid state remains in effect (the mere expiry of the signature validity does not switch live enforcement on). If the master is unreachable at that point, the alarm `ControlExpired` (log/status) is also raised.
- In dry run: no new entries (including no immediate blocks); removals continue; existing entries expire via TTL. When leaving dry run, the target set is applied as an initial reconciliation. `dry_run_max_secs` (enforcer) optionally limits the duration.
- In dry run, the remote bouncer delivers no new block entries via the pull endpoint.

### 6.6 Allowlist and never-block

- **Built-in never-block set** (always active, cannot be disabled): loopback, RFC 1918, link-local, CGNAT, ULA, multicast, documentation networks, reserved ranges.
- **Enforcer**: additionally master endpoints (`master_endpoints` – at least one is mandatory, so that the master is never blocked), own interface addresses, default gateway and DNS resolvers (derivation in `protect.rs`), local `allowlist`.
- **Master**: global and zone-specific allowlists (`[allowlist]` in `master.toml` and via the API `PUT …/allowlist`). Via the API, `operator` may add at most /24 (v4) or /64 (v6); wider only `admin`, with a reason; hard floor of /16 or /32 for all roles. Signals for allowlisted addresses are discarded and lower the trust of the reporter when they accumulate.
- **Distribution**: the master allowlist of the zone (global and zonal, excluding built-in networks) reaches clients, bouncers and bouncer agents in the signed snapshot or delta and is cut out there in addition to the local lists. A change via the API reaches running subscriptions as a new signed snapshot; recipients discard overlong or invalid allowlists (at most 2,000 entries) entirely.
- **Block scope** is never automatically wider than /24 (v4) or /64 (v6); wide manual blocks only by `admin`, with a TTL cap (`admin_wide_max_ttl`, default 7 days) and a count limit (`max_admin_wide_blocks`). Manual blocks are cut out around allowlist entries. An allowlist change that would split an `admin_wide` block into too many parts, or leave no part of it, is rejected with 422 (`admin_block_fragmented`) before anything is stored; at startup such a block stays unchanged.
- **Master, additionally never blocked**: admin/management networks (`admin_allowed_networks`, `admin_allowed_sources`; a wildcard `/0` does not count), addresses of the configured peers and community masters (host names resolved at startup, on changes and every 10 minutes; on failure the last addresses remain), and addresses of the zone's own active clients. Manual blocks cut these ranges out; the response lists them (`cut_out`). A client address that cannot be recorded because the table is full (100,000 entries) is unprotected; the master reports this as an alarm (at most once per minute).
- **Own addresses of the master host**: the host addresses (`/32`, `/128`) of its network interfaces and its default gateways (IPv4 and IPv6) are never blocked in any zone. Loopback, link-local, multicast and unspecified addresses are left out, because the built-in set covers them. They are read at startup, before the startup pass, and in the 10-minute job. A new interface address protects new blocks at the next read and cuts existing blocks at once (trigger `own_address_changed`); a removed address leaves the set. A default gateway protects new blocks at the next read, but cuts existing blocks only after it was seen in two consecutive reads, because it can be influenced from the local network (IPv6 router advertisements, a rogue DHCP server). A failed read keeps the last known set and logs a warning. Rejections, audit entries and metrics name this kind `own_address` (not `peer` or `admin network`). Inside a container these are the container's addresses; see [SETUP](SETUP.md).
- **Retroactive never-block** (`allowlist_apply.rs`): when the protected set of a zone changes, existing active block decisions are adjusted like on an allowlist change: fully covered blocks are withdrawn, partly covered blocks are replaced by the remaining parts (one store transaction, revocation to the peers first, fail-closed); `admin_wide` blocks are never withdrawn and stay unchanged with the audit alarm `alarm.admin_wide_block_kept` (at most once per block and trigger cause). The protected set for existing blocks contains the **confirmed** client addresses only, and only while the client is at them; a client that has moved away from its confirmed address protects nothing there until it returns (the confirmation stays stored). See the next bullet. Triggers: client approval (the address the client is known with, in that zone), confirmation of a client address (`protect-address`), a literal IP peer endpoint added or changed (at once), DNS-resolved peer addresses (see below), and startup (full pass over all zones; the admin networks are read only at startup). Triggers that add specific networks plan only against those networks, with the indexed store query; startup and retries scan the whole zone. Each run writes `never_block.adjust_decisions` (intent: trigger, cause with client ID and address, or peer ID and added networks, and the planned counts) and a follow-up `never_block.adjust_result` (final counts; `completed` or `partial`). Revocations of such a run carry the reason `never_block_change` and cost no peer trust. A failed decision is audited as `never_block.adjust_decision_failed`, a failed run as `alarm.never_block_adjust_failed`; its scope stays pending. The retry job checks every 10 minutes and runs each pending scope with a full pass once its own backoff is due: 10 minutes after the first failure, doubled per further failure, at most 6 hours. A failed retry alarms at its first failure and then once a day while the scope keeps failing (never-block: `alarm.never_block_adjust_failed`; allowlist: `alarm.allowlist_adjust_failed`). The retry runs in its own task, so it does not block the other jobs. A return to the confirmed address re-cuts automatically: when a client that moved away comes back to its confirmed address, the blocks that cover it and were created in the meantime are cut at once, in a spawned task, with the trigger `client_address_returned`, under the same rate limit as the address checks. The return cut runs only while the client is at the confirmed address, and the task checks that again under `allowlist_lock` before it cuts. The allowlist retry covers the global scope and the zone scopes separately; the never-block retry runs a global pass over all zones. A new block and the adjustment run under `allowlist_lock` (read and write side), so a block computed against the old set cannot be stored after the adjustment planned it.
- **Client address changes:** a changed client address protects only NEW blocks; existing blocks are not changed automatically, so a compromised key that connects from changing addresses cannot lift blocks. If active blocks of the zone cover the new address, the master writes a warning and the audit alarm `alarm.client_address_changed` (zone, client ID, old and new address, number of affected decisions). The covering check runs at most once per client and 10 minutes; a skipped check is counted, and the audit entry is written at most once per client and hour. Each entry reports the skipped checks and the addresses not audited since the previous entry. The open alarm follows the checked address; a skipped address does not update it, but it is remembered (at most 16 per client, the most recent ones) and checked at the next free slot, even when the client is back at the checked address; its alarm names that address. More than 10 skipped checks within an hour write one `alarm.client_address_checks_skipped` entry, even without an alarm. Protection follows the last seen source address, so a client that alternates between two addresses (dual stack, NAT) is protected only at the current one. After a restart, checks for addresses that were skipped before the restart are not carried over. The panel shows the previous confirmed address and the number of covering blocks next to the confirm button. An administrator confirms the address with `POST /api/v1/zones/{zone}/clients/{client}/protect-address` (role `operator`, the role that approves clients and changes zone allowlists; the stricter of the two, since both need it), with the panel button "Adresse bestätigen" or `swarmblockctl client protect-address`. The body names the address that was reviewed; a different current address gives 409, so a stale address is never confirmed. The intent is audited before the change; the confirmed address survives restarts. Confirming an address closes the open alarm only if the alarm is for that address. Removing a client deletes its confirmed address and alarm state; `approve` takes the reviewed address as `expected_address`: if the client's address differs, the client stays pending and the request fails with 409.
- **DNS-resolved peer addresses:** new blocks are protected at once. An existing block is adjusted for a resolved address only if the address is seen in two consecutive refreshes and was first seen at least 30 minutes ago (refreshes run every 10 minutes and on every change of the peers), and at most 16 addresses per peer endpoint and hour are adjusted. Beyond that, the address is not adjusted and the alarm `alarm.peer_address_adjust_capped` is written, at most once per endpoint and hour. An endpoint missing from a refresh keeps its last cached addresses. Literal IP endpoints set by an administrator are adjusted at once.

### 6.6a Known services (vendor lists)

- **Source**: each `[[known_services]]` entry (`known_services.rs`) is downloaded over HTTPS from the vendor, with the hardened
  client of the provider connections (`access/portal/oidc.rs`, `http_client`): TLS 1.3 with certificate verification,
  no redirects, no proxy, only public addresses, 1 MiB per URL. All URLs of a service must succeed.
- **Check**: the body is parsed (JSON: every string that is a network; otherwise the whitespace-separated tokens of the
  lines without comments). Each network must be canonical, public, and not wider than /8 (IPv4) or /19 (IPv6); one
  violation rejects the download. Contained and sibling networks are merged.
- **Adoption**: the first list and a change of more than 20 % of the entries or of the covered address space of one family
  are stored as pending and need an operator's confirmation (`POST /api/v1/known-services/{name}/confirm` with the
  hash of the pending state, 409 if it changed). A smaller change is adopted at once. The audit entry is written before
  the change (fail-closed).
- **Placement**: `scope = "global"` entries are kept apart from the API allowlist (`Allowlists::services`, so `GET` and
  `PUT` of the allowlist do not mix them), but they protect like the allowlist and reach the clients in the signed
  allowlist. An adoption goes through `apply_allowlist_change` and the version bump. `scope = "community"` entries feed
  the community allowlist (`PeerHub::reload_community_allow`).
- **Limit**: the global list of a zone (API entries and known-service entries) stays within the 2,000 entries of the
  signed list; an adoption that would exceed it is refused (`alarm.known_service_refused`), and so is a `PUT` that would
  exceed it.
- **Storage**: the state of a service is in the state table (adopted time, pending time, last success, last error,
  time of the last alarm). The entry lists are allowlist rows (`known:<name>`, `known:<name>:pending`), because a state
  value is limited to 4 KiB. A service removed from the configuration is not loaded at the next start.
- **Locks**: downloads run without any lock. Deciding and adopting run under `allowlist_lock` (write side).

### 6.7 Source limits and abuse protection

- Enrollment: rate limit per source IP (`enroll_per_minute`, `enroll_burst`), size checks, token single-use and time-limited.
- Data path: push/subscribe/heartbeat rates per client, verification cost budget (signature checks), batch and size limits, streams per client limited.
- Trust per client (starts low, grows only through confirmation by other independent clients, deducted for allowlist hits/misbehavior).
- Peers: rate limits and verification cost budget per peer, source limits (`source_max_*`), bounded quorum storage per sender/vote, hop limit.
- Admin API: source network restriction (`admin_allowed_networks`/`admin_allowed_sources`), failed-auth block, login block per (user, source address), write rate limits, origin check of write requests, Argon2id passwords, TOTP, sessions (30 min idle / 8 h absolute, cookie `__Host-swb_session`, CSRF header).
- Keystore: encrypted files with passphrase (file/credential preferred); CA, signing and TLS keys kept separate.

### 6.8 Known limitations of the security model

- Certificate lifetimes: client and bouncer certificates expire after `cert_validity_client` (default 7 days) unless they are renewed before expiry; the client daemon and the bouncer do this themselves. The master's server certificate lasts 365 days and is renewed when due (see [STATUS.md](STATUS.md)).
- Bouncer connections to external APIs (Cloudflare, AWS, OPNsense) are only PQ-protected on a "best effort" basis; these targets cannot verify the master signature themselves. The bouncer is the trusted component there. The target backends have not been tested against real APIs.
- The plain-text list of the pull endpoint (`/v1/blocklist.txt`) is unsigned.

---

## 7. Access master and access portal

Small setups do not run their own community. They join an **access master**: a master with `[access] enabled = true`. The access master keeps the accounts of small masters and their tokens. A small master joins with a one-time token (`swarmblockctl community join --token-file`).

Accounts can also sign in at the **access portal**, a separate public HTTPS listener (`[access.portal]`). Its pages are rendered on the server, need no JavaScript and send a strict Content Security Policy. Two sign-in methods exist:

- **E-mail link**: the user enters an address, and the master sends a sign-in link by SMTP. The link is valid for `link_ttl` (default 15 minutes; allowed range 1 minute to 24 hours). After the click, the browser gets a session cookie (`__Host-swb_portal`). The master stores a hash of the canonical address for login, uniqueness and bans. The address itself is stored encrypted and is used only for notifications. The number of open links per address is limited (`link_address_per_hour`).
- **OIDC login**: the portal redirects to a configured provider (`[access.portal.oidc]`). The master checks the answer of the provider and identifies the account by its e-mail address and by the OIDC identity. `allowed_email_domains` limits which e-mail domains may sign in. The OIDC state is kept in the cookie `__Host-swb_oidc`. The rules for the connection to the provider are in [SETUP.md](SETUP.md), section 11a.

**Accounts and tokens**: account owners manage their own account in the portal (self-service only). Master-wide admins can issue and invalidate access tokens and lock or remove accounts (`access/accounts.rs`).

**Bans**: an admin bans a login identity (e-mail address or OIDC identity). A banned identity cannot sign in. Each attempt is audited (`access.portal_banned_attempt`, at most once per time period). Registering a banned identity again needs approval from a master-wide admin (`approve_banned`). An admin lifts a ban with `POST /api/v1/access/bans/unban`.

**Cooldown**: after an account is deleted, its address cannot register again for `reregister_cooldown` (default 7 days). During the cooldown the registration is refused.
