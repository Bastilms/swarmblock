English | [Deutsch](../de/ARCHITECTURE.md)

# swarmblock – Architecture: how the Go code works

This document describes the Go code of branch `go` as it is written on 2026-12-22. Code references have the form
`path`: function. What is not written yet is marked as such; [STATUS.md](STATUS.md) lists the state of each part,
[TECH_STACK.md](TECH_STACK.md) holds the concept and the decisions, and the ADRs in [../adr/](../adr/) hold the reasons.

## 1. Terms

| Term | Meaning |
|---|---|
| Signal | One observation of a client: a scenario matched, an IP, a time, a source. Clients send signals in batches. |
| Scenario | A rule that turns log lines into signals (patterns, thresholds, window, severity). See [scenarios/README.md](../../scenarios/README.md). |
| Zone | A tenant or site of a master with its own policy, clients, allowlist and version counter. |
| Decision | A block or allow entry of a zone, with a TTL. The master creates decisions from signals (quorum). |
| List | The signed state of a zone at one version: a snapshot (from 0) or a delta (from the cursor), with `valid_until`. |
| Control frame | A signed dry-run switch for a zone, a client or a master. |
| Enforcer | The privileged process of a client that writes the firewall. |
| Bouncer | A remote consumer of the list that writes to an external service (Cloudflare, AWS WAF, OPNsense) or an agent on another host. |
| Master | The process that receives signals, scores them, issues decisions and sends lists to its clients. |

## 2. Processes and binaries

| Process | Binary and command | Package | Runs as, privileges |
|---|---|---|---|
| Master | `swarmblock-master init \| run \| scenario \| token \| api-token \| peer` | `cmd/swarmblock-master`, `internal/master` | Dedicated user (`swarmblock-master`), no capabilities |
| Client daemon | `swarmblock-client daemon` | `cmd/swarmblock-client`, `internal/client` | User `swarmblock`, no firewall rights |
| Client enforcer | `swarmblock-client enforcer` | `internal/enforce` | User `swarmblock-enforcer` with `CAP_NET_ADMIN` only |
| Docker reader | `swarmblock-client docker-reader` | `internal/client` (`reader.go`) | User `swarmblock-docker`, read access to the Docker socket |
| Enrollment and status | `swarmblock-client enroll`, `status` | `internal/client` (`auth.go`, `status.go`) | Run by hand. As root, `enroll` runs the enrollment as the service user and installs the master key (see [SETUP.md](SETUP.md)) |
| Remote bouncer | `swarmblock-bouncer run \| enroll \| status \| agent-token \| pull-token` | `cmd/swarmblock-bouncer`, `internal/bouncer` | User `swarmblock-bouncer` |
| Bouncer agent | `swarmblock-bouncer agent enroll \| fetch \| apply` | `internal/bouncer/agent` | `fetch` unprivileged, `apply` with the privileges of the firewall |
| Admin CLI | `swarmblockctl` | `cmd/swarmblockctl`, `internal/ctl` | Run by hand with an API token (`--token-file` or `--token-stdin`); talks to the admin API |

The client daemon and the enforcer are separate processes that talk over a Unix socket. The daemon parses logs and
talks to the master; it never touches the firewall. The enforcer accepts only typed requests and checks every entry
itself. The Docker reader is a third process, so the daemon never needs the Docker socket either.

### 2.1 Packages

| Package | Content |
|---|---|
| `internal/wire` | All JSON messages between components, paths, size limits (`MaxListBytes`, `MaxSignalsPerBatch`, ...). |
| `internal/sign` | Hybrid keys (Ed25519 AND ML-DSA-65), the `Signed` envelope, the signing contexts. |
| `internal/pki` | Internal CA, leaf certificates, TLS configurations, the encrypted key store (`FileKeyStore`). |
| `internal/fsutil` | Private directories, atomic writes, reading of secret files with permission checks. |
| `internal/netset` | Prefix arithmetic, protected sets, the built-in never-block set (`Builtin`). |
| `internal/list` | Receiver of signed lists: signature, version, `valid_until`, rollback protection, desired blocks, control frames. |
| `internal/liststore` | Persistent state of the enforcer: entries, dry-run state, write times. |
| `internal/scoring` | Policy, score board, trust ledger. |
| `internal/scenario` | Scenario format, validation, signed scenario packages. |
| `internal/store` | `Store` interface with SQLite and PostgreSQL implementations (master, sections 9.1 and 9.4). Migrations in `internal/store/migrations` (SQLite) and `internal/store/migrations_pg` (PostgreSQL). |
| `internal/session` | Client identity and enrollment with a token, TLS client for the master. |
| `internal/master` | Master logic: signals, scoring, decisions, streams, enrollment, heartbeats, jobs, known services. |
| `internal/master/api` | Admin API and the panel, built from the route table in `routes.go`; `run` starts it when `admin_listen` is set (see 3). |
| `internal/ctl` | `swarmblockctl`: command table (`commands.go`), HTTP client for the admin API (`client.go`), output. |
| `internal/client` | Sources, detection, outbox, daemon, status, enrollment. `internal/client/source` reads the sources, `internal/client/detect` matches scenarios. |
| `internal/enforce` | Enforcer core (`core.go`), backends (`nft.go`, `ipset.go`, `ufw.go`), local IPC (`ipc`). |
| `internal/bouncer` | Remote bouncer: engine, targets (Cloudflare, AWS WAF, OPNsense), pull endpoint, metrics. `internal/bouncer/agent` is the agent. |
| `internal/peer` | Protocol helpers of the federation: offers, policies, signed hops, peer HTTP handler, abuse counter. The master side is `internal/master/federation*.go`. |
| `internal/community` | Consensus core of the community master: quorum per scenario, median score and lifetime, canary, disputes, withdrawal. It knows neither network nor HTTP. |
| `internal/access` | Access master: accounts, enrollment tokens, join, votes of small masters, trust ledger. |
| `internal/portal` | Access portal: e-mail link, OIDC, mail, pages. It has its own listener. |
| `internal/e2e` | End-to-end tests of the components (test files only). |

## 3. Listeners and ports

| Process | Listener | Default | Protocol and authentication |
|---|---|---|---|
| Master | `client_listen` | `0.0.0.0:7443` | HTTP/2 over TLS 1.3 with X25519MLKEM768, mutual TLS: only ML-DSA-65 client certificates from the own CA (`pki/tls.go`). Paths `/v1/signals`, `/v1/stream`, `/v1/heartbeat`, `/v1/renew` (`internal/master/handlers.go`). |
| Master | `enroll_listen` | `0.0.0.0:7444` | Server TLS only, no client certificate. Path `/v1/enroll`. The client is authenticated by its one-time token. |
| Master | `metrics_listen` | `127.0.0.1:9464` | Plain HTTP `GET /metrics` (Prometheus text, `internal/master/run.go`: `ServeMetrics`). Outside loopback only inside `admin_networks` and with `metrics_token_file`. |
| Master | `admin_listen` | off (no default) | HTTPS with `admin_cert_file` and `admin_key_file` (Go's TLS defaults, HTTP/2 or HTTP/1.1). Plain HTTP is accepted only on a loopback address (`internal/master/api/api.go`). `admin_allowed_networks` and `admin_allowed_sources` filter the connections, `admin_trusted_proxies` sets the proxies whose `X-Forwarded-For` counts. The panel is served from `admin_panel_dir`. Login by session cookie with CSRF token, or by API token. The TLS setting is not the one of the other own paths; see below. |
| Client | enforcer socket | `/run/swarmblock/enforcer.sock` | Unix socket, mode 0660, the peer user is checked (`ipc.peer_uid`), at most 2 simultaneous connections (`internal/enforce/ipc/ipc.go`). |
| Client | syslog receiver | off; `sources.syslog.listen` | TCP only, sender allowlist, optional TLS 1.3 with client certificate (`tls_pq_only` for post-quantum key exchange only), at most 64 simultaneous connections (fixed in the code; `client.toml` does not set it). |
| Client | Docker reader socket | set with `reader_socket` (no default) | Unix socket between daemon and reader, mode 0660; the daemon checks the user of the peer (`ReaderUser`). |
| Bouncer | `pull.listen` | off | TLS with its own certificate; endpoints `/v1/blocklist.txt`, `/v1/snapshot`, `/v1/deltas`; tokens from the pull-token file. |
| Bouncer | `agent_pull.listen` | off | Mutual TLS with agent certificates; `/v1/snapshot`, `/v1/deltas`, `/v1/renew`. |
| Bouncer | `agent_pull.enroll_listen` | off | TLS without client certificate, enrollment only (`/v1/enroll`). |
| Bouncer | `metrics.listen` | off | Plain HTTP. The configuration check accepts only `127.0.0.1`, `::1` or `localhost` as the host (`internal/bouncer/config.go`); the listener itself does not check it again. |

The listeners of the master, the enrollment, the peers and the bouncer's agent endpoints use TLS 1.3 with the single
key-exchange group X25519MLKEM768 (`internal/pki/tls.go`); the pull endpoint of the bouncer uses the same group but
token authentication instead of a client certificate (`PullServerConfig`, the documented exception in TECH_STACK 5.11).
There is no option for a classical fallback on these listeners.

**Admin API:** it does not use `pki`, because browsers need an ordinary certificate (`loadTLS` in
`internal/master/api/api.go`). It accepts TLS 1.3 only and prefers X25519MLKEM768 (ADR-0028). The server counts
connections with classical key exchange (`swarmblock_external_classical_tls_total`, label `admin`) and logs the first
one. `swarmblockctl` insists on X25519MLKEM768.

## 4. Data flow: from a log line to a firewall entry

```
log file / journald / docker reader / syslog
   -> client source (internal/client/source)
   -> detection with the scenarios (internal/client/detect, scenarios.pkg)
   -> outbox in state.db (internal/client/store.go)
   -> batch every batch_interval_secs (1..5 s) or batch_max (1..500)
   -> POST /v1/signals on the client listener (internal/master/signals.go: handleSignals)
        validation: observed_at window, dedup, rate limits, own-client checks
        scoring: internal/scoring (threshold per k tier, decay, trust, per-client cap)
   -> decision (internal/master/decisions.go: issueDecisions), protection check (protect.go)
   -> zone version + 1, decisions stored in master.db
   -> notify the streams of the zone (internal/master/bus.go)
   -> GET /v1/stream?from=<cursor>: snapshot or delta lines of signed SyncMessages (stream.go)
   -> client daemon: verify with master.pub, rollback check, valid_until (internal/list)
   -> IPC to the enforcer (internal/enforce/ipc)
   -> enforcer core: dry run, protected set, limits, TTL (internal/enforce/core.go)
   -> backend: nftables (default), iptables + ipset, or ufw (experimental)
```

Local immediate blocks take a shorter path. For a clear local attack, the daemon asks the enforcer for a block of one
address with a short TTL (`immediate` limits: TTL, rate, active count) and reports the signal to the master in parallel.
A local immediate block is never sent to other clients.

Bouncers take the same list. A remote bouncer (`internal/bouncer/engine.go`) verifies the list, applies the entries
through its target and serves the list to pull consumers and bouncer agents. The agent (`internal/bouncer/agent`)
fetches the signed snapshot and deltas in one process and applies them in another, which has the firewall rights
(`apply_state_dir` holds the rollback floor and the applied entries).

## 5. Keys, certificates and signatures

### 5.1 Master

| File (in `data_dir/keys/`) | Content | Protection |
|---|---|---|
| `ca.key` | CA seed and CA certificate (DER), ML-DSA-65 | AES-256-GCM, key from Argon2id (64 MiB, 3 passes, 1 lane) of the passphrase |
| `signing.key` | Seed of the hybrid master signing key (Ed25519 + ML-DSA-65) | same |
| `admin-totp.key` | Key that seals the TOTP secrets of the panel users (`totpKeyName`, used when the admin API runs) | same |

`swarmblock-master init` writes these files and `master.db`, once. A second `init` is refused ("master already
initialised", `internal/master/run.go`: `Init`). The passphrase is read from `passphrase_file` (or from the systemd
credential) and never from a command-line argument (`internal/master/config.go`: `Passphrase`). The file must not be
readable by group or others.

The server certificate of the listeners is issued from the CA in memory at start (`IssueServerCert`) and renewed by a
job; its validity is 365 days. The CA is valid 3650 days. Client and bouncer certificates are valid for
`cert_validity` (default 7 days), so a client that is removed or suspended loses its certificate at the next renewal
and in addition loses the stream at once (each wake-up of a stream checks the client again, `stream.go`).

### 5.2 Client and bouncer

| File | Where | Content |
|---|---|---|
| `keys/identity.key`, `keys/identity.crt` | `state_dir` | ML-DSA-65 key of the participant (created on the host, never sent) and its certificate, issued by the master at enrollment (`internal/session`). |
| `master.pub` | `master_key_file`, default `/etc/swarmblock/master.pub` | The master's public key, written at enrollment. Owned by root (the enforcer refuses it otherwise). |
| `state.db` | `state_dir` | Outbox, source offsets, pinned values (scenario version), local blocks. |
| `scenarios.pkg` | `state_dir` | The last signed scenario package from the master. A configured `scenario_package` takes precedence. |
| `agent.key`, `agent.crt` | bouncer agent state dir | Identity of the agent, enrolled with the bouncer's CA (`internal/bouncer/agent/fetch.go`). |

Enrollment (`internal/session/session.go`: `Enroll`): the client creates its key pair, sends the CSR with the token
to the enrollment listener, checks the master CA fingerprint and the master key ID that the token carries, and stores
the certificate and the master key. Tokens are one-time, short-lived (at most 7 days) and bound to a zone and a kind
(client or bouncer). They are stored as hashes.

### 5.3 What is signed, and why

Signatures are used only for data that outlives a connection or is relayed. Every other message is protected by the
mutual TLS session (ADR-0028). Signed data has a `wire.Signed` envelope:

```json
{"key_id": "...", "payload": "<base64 of the raw JSON bytes>", "ed25519": "...", "mldsa65": "..."}
```

The signature covers the signing context, a zero byte and the payload bytes. There is no canonical JSON form: the
bytes that were signed are the bytes that are checked (`internal/sign/sign.go`: `Sign`, `Verify`, `edMessage`).
Both parts must verify. Each message type has its own context label:

| Context | Signed data | Checked by |
|---|---|---|
| `swarmblock-list-v1` | snapshots and deltas of a zone | client daemon, remote bouncer, bouncer agent |
| `swarmblock-control-v1` | dry-run switches | client, remote bouncer |
| `swarmblock-scenarios-v1` | scenario packages | client daemon |
| `swarmblock-decision-v1`, `-hop-v1`, `-revocation-v1` | decisions with their origin, hops, revocations between masters | peers |
| `swarmblock-dispute-v1` | disputes of a sub-master about a community decision | community master |
| `swarmblock-join-v1` | join proof of a small master | access master |
| `swarmblock-peer-offer-v1` | peer offers | peers |
| `swarmblock-directory-v1` | key directory: defined, not used; received directory messages are ignored | none yet |

Signals are not signed. The client's connection authenticates it; the master counts and judges the signals.

## 6. Zones, versions and streams

- A zone has a policy (`scoring.Policy`, stored as JSON in the `zones` table), a zone dry-run switch, and its clients.
  A client is `pending` after enrollment, `active` after approval and `suspended` or removed by an operator.
- Every change of a zone gives it a new version, a monotonic counter (`version`). A list carries `from`, `version`,
  `valid_until_ms` and `master_time_ms` (`internal/wire/wire.go`: `List`).
- `GET /v1/stream?from=N` answers with newline-delimited `SyncMessage` lines and never ends. From 0 it starts with a
  snapshot; from a cursor it sends the deltas after that cursor. Then it sends every change of the zone. A stream that
  does not take a line within 30 s ends, and the client reconnects with its cursor (`stream.go`: `writeDeadline`).
- Each client may hold at most `max_streams_per_client` streams (default 2); the master holds at most
  `max_streams_total` (default 20,000).
- Lists have a validity (`list_validity`, default 1 h). The master refreshes every zone at half of it
  (`internal/master/jobs.go`: `listRefresh`), so a healthy client always has a list that is still valid.
- A client accepts a list only if the signature is valid, the zone is its own, the version is not older than the
  stored one (rollback protection) and `valid_until` lies in the future (`internal/list/list.go`).
- Snapshots are cached per zone while their `valid_until` lies in the future (`snapshotCache`).

### 6.1 Peer quorum (federation)

A decision that a peer master sends becomes a block of a zone only when votes reach the peer quorum. The rules follow
the reference (`quorum.rs`, ADR-0012). They are implemented in `internal/master/federation*.go` and `internal/store/peers.go`.

- **Vote.** One origin's decision for one target (normalized prefix) in one zone. Its voter is the operator of the origin,
  or the origin master without an operator. A voter has at most one vote per target. A newer vote of the same voter
  replaces the older one, unless the older one is live and weighs more and comes from another sender, so a relay cannot
  weaken a direct vote.
- **Time.** A vote counts while its decision is not expired and was seen within `window_secs` of the zone.
- **Revocation.** An origin's revocation removes exactly the vote of its own decision. A newer vote of the same voter stays.
- **Independence.** Votes that share an identity (the operator or master of the origin, or of the master that delivered
  it) count as one vote with the highest weight in their group. A relayed copy and the origin's own vote through the same
  master are therefore one vote.
- **Quorum.** At least `k_peer` votes that are not single sources, and a weight sum of at least `t_peer`. A single source
  adds its weight (`single_source_weight` at most) but never counts as a voter. A manual block has no scenarios, so it is
  always a single source.
- **Adoption.** The strongest vote that is not a single source (highest weight, then newest) is adopted with the chain
  its origin signed, as received. It keeps the expiry its origin signed. Then all votes of the target are spent.
- **Overlap.** Votes are per exact target: a /24 and an address in it are two quorums. An own block that covers the
  target makes a peer decision superfluous: it is neither a vote nor a confirmation. An allow that overlaps the target refuses it.
- **Revoked adoption.** A revoked adopted decision is withdrawn and its ID stays tombstoned, so a late copy is refused.
  The revocation adopts nothing. Votes for the target that arrive later (with their own IDs) start a new quorum.
- **Limits.** Per zone, a sender and a voter hold at most 1000 votes each (fixed in code). At `max_entries` in total, the
  oldest vote of the sender with the most votes is displaced, so a flooding peer cannot push out the votes of others.
- **Trust.** An administrator's removal of a decision from a peer costs its delivering master and its origin trust. An own
  decision that overlaps a peer decision confirms it once and gains trust for it. Decisions from peers never confirm,
  and a peer gains nothing by repeating a block we already have (ADR-0022).
  A decision against the address of an active client costs the sender trust.
- **Tombstones.** They are kept per decision ID and origin. An origin and a sender hold at most 1000 tombstones each for
  decisions this master never adopted; further ones are refused with `sender_limit`. A revocation of an unknown
  decision that is older than the longest peer TTL plus the clock skew is refused with `expired`: it stores no tombstone
  and costs no trust.
- **Cut blocks.** When a protection cuts an adopted block, the parts keep the chain and the ID of the original. The
  revocation of the origin, the removal of the peer and a resync reach them.
- **Peer addresses.** A literal endpoint address is protected at once. For a host name, the first confirmed resolution counts
  only within one hour after an administrator set the endpoint, or set it again. It is stored and adjusts existing blocks.
  After that hour, addresses protect new blocks only and raise `peer_address_changed`, once per peer and hour. More than
  16 addresses are ignored (`peer_addresses_too_many`).
- **Polls.** A peer may have one poll running: a second GET or HEAD gets 429. Above 20 polls per second they are delayed.
  POST is not limited.
- **Pruning.** Every minute the master deletes votes of expired decisions and confirmations of decisions that were removed
  or expired.

## 7. Protection rules

Some addresses must never be blocked. Every master decision and every enforcer entry is checked against the same
rules, in the master before the decision is stored and in the enforcer before the entry is written.

| Reason (`internal/master/protect.go`) | What is protected | Where it comes from |
|---|---|---|
| `builtin` | loopback, private, link-local, CGNAT, multicast and similar ranges | `netset.Builtin()` (`internal/netset/netset.go`) |
| `allowlist` | global and zone allowlists | `allowlist` table, admin API (not yet started) and the `allowlist` setting of the client |
| `admin_network` | the admin networks of the master | `admin_networks` in `master.toml` |
| `peer` | peer masters | federation (`internal/master/federation*.go`) |
| `own_address` | addresses of the master itself | `internal/master/own.go`, read every 10 minutes |
| `known_service` | adopted vendor and crawler lists (scope `global` or `community`) | `known_services` in `master.toml`, `internal/master/known.go` |
| `client_address` | addresses last seen from the zone's active clients | `internal/master/protect.go`: `shields` (creation only) |

The enforcer adds its own never-block set: `master_endpoints` (the masters, so a client never blocks its own master),
its own interface addresses, the routing table and `/etc/resolv.conf`, and the allowlist of the client. The daemon reports the masters' addresses as extra protected
addresses (`KindExtraProtected`). The enforcer accepts at most 8 (`maxExtra`), changes them at most once a minute
(`extraInterval`), and refuses an address inside a block of the current or last valid list or of a local block, unless it
is a configured `master_endpoints` entry (`internal/enforce/core.go`: `setExtra`). A block that overlaps a protected address is cut down: the
enforcer blocks all sub-prefixes except the protected addresses (decision 47 in [TECH_STACK.md](TECH_STACK.md)).

Wide blocks are limited. `max_wide_blocks` (master, default 100) and `max_wide_blocks` (enforcer, default 16) cap the
number of entries with a prefix shorter than /24 (IPv4) or /64 (IPv6). Manual blocks by `admin` may be wider only with
a TTL no longer than `max_admin_wide_ttl` (default 7 days) and an audit entry.

## 8. Restart and outage rules

These rules follow [ADR-0025](../adr/0025-keep-blocks-until-their-own-expiry-without-the-master.md). Lifted blocks are
the one accepted exception: a block that the master lifted during an outage stays until a new valid list arrives.

| Event | What happens |
|---|---|
| Master stops | Clients keep their last valid list. Blocks stay until their own `expires_at`. The client logs `ALARM` once and reports `list_state = Expired` and `fallback_active`. |
| Master comes back | Clients reconnect with their cursor. A new valid list replaces the old one; blocks that were lifted in the meantime disappear. |
| Client daemon restarts | Outbox and source offsets come from `state.db`; signals that were not sent yet are sent. |
| Enforcer restarts | Restores its entries from `blocklist-state.json` in `state_dir` and sets them without a control frame, unless the master was in dry run when they were stored. Entries stay until their own expiry. While the clock is behind the last write (no NTP after a boot), nothing is removed. |
| Enforcer stops | Existing firewall entries stay until their TTL expires (`internal/enforce/run.go`). |
| Master restarts | Zones, clients, decisions and the scenario version are loaded from `master.db` (SQLite) or the database (PostgreSQL) (`loadState`). The server certificate is issued again. |
| Remote bouncer restarts | The list is in memory only. It serves no list until it reaches the master again. `run --reset-rollback-state` deletes `state.json` deliberately. |
| Bouncer agent restarts | `apply` restores its applied entries from `apply_state_dir` with the same rules as the enforcer. |
| Scenario package is older than the stored one | Refused (rollback protection, `internal/client/daemon.go`: `verifyPackage`). |

## 9. Storage

### 9.1 Master (`data_dir/master.db`, SQLite WAL, `modernc.org/sqlite`)

Migrations in `internal/store/migrations`: `0001_init.sql` (zones, clients, enrollment_tokens, revocations, decisions,
decision_log, strikes, seen_batches, audit_events, master_state, api_tokens, users, sessions, allowlists) and
`0002_outbox.sql`. Applied migrations do not change (ADR-0020). `store.Store` is the interface; PostgreSQL is the second
implementation (section 9.4). Migrations 0003 (peers), 0004 (access master), 0005 (community decisions), 0006 (community entries in the outbox,
with the outbox kinds below) and 0007 (membership of a small master at an access master) are in the tree; see [STATUS.md](STATUS.md) for the state of the code that uses them.

Audit events are kept for `audit_retention` (default 365 days). Strikes are kept 30 days and outbox rows 7 days, both
pruned hourly (`jobs.go`: `pruneJob`). A removed decision is deleted, with its peer chain, once it was removed and
expired at least 7 days ago (`decisionRetention`) and the change log no longer names it. The change log keeps the
newest `log_keep` versions per zone, so that bounds how soon a removed decision goes. Active decisions are never deleted.

The outbox of the master (table `outbox`) has four kinds. `upsert` and `remove` announce a shared decision of a zone to
its peers. `dispute` queues a dispute for one upstream community master. `community` carries a version or a revocation of a
community decision, to one sub-master (a targeted entry) or to all downstream sub-masters. An entry of a community decision
is written in the same transaction as the change it reports, and a peer's acknowledgement records its delivery (ADR-0023).

### 9.2 Client (`state_dir/state.db`, SQLite WAL)

Tables `offsets` (position per log file or journal cursor), `outbox` (signals waiting for the master), `pinned`
(scenario version and similar values) and `local_blocks` (immediate blocks with their TTL) (`internal/client/store.go`).

### 9.3 Enforcer, bouncers, agents (JSON files)

| File | Process | Content |
|---|---|---|
| `blocklist-state.json` (`enforce.StateFile`) | enforcer | entries with expiry, dry-run state with the time of the write |
| `state.json` | remote bouncer | rollback floor and entries |
| `pull-tokens.json`, `agents.json` | remote bouncer | hashes of pull tokens and agent identities |
| `state.json`, `agent.json` | bouncer agent | applied entries and rollback floor; identity (ID and zone, no secret) |

Files are written atomically (`internal/fsutil`: `WriteAtomic`) with the mode of their purpose; secrets are 0600 in
0700 directories.

### 9.4 PostgreSQL, leader, standby and epoch (`internal/store/postgres.go`, `internal/store/leader.go`)

Built as step 1 of the large mode (ADR-0031). The settings are in the `[postgres]` section (`dsn_file`, `ca_file`, `internal/master/config.go`), the setup in SETUP, section 13. Without `[postgres]` the master keeps SQLite.

- Driver `github.com/jackc/pgx/v5`, migrations in `internal/store/migrations_pg`. Write transactions run under one shared advisory lock; across all instances of one database they are serial.
- Leader: `leader.go` holds a session advisory lock on a dedicated connection. Only the leader runs scoring, jobs, peer connections and the admin API.
- Standby: the other instance waits without listeners, without jobs and without migration, and tries every 2 seconds. It takes the lock when the leader fails (`runStore` in `internal/master/storage.go`).
- Epoch: each takeover raises the epoch in the table `leader`. Every write transaction checks it after the write lock (`checkEpoch`). A leader that was cut off cannot write any more; it exits as soon as it loses the lock.
- Keys (`internal/master/keystore.go`): the CA and signing keys are files that the operator copies once to each instance. Keys created later (TOTP, access root, community link) are in the database, sealed with the passphrase, and a takeover finds them there.
- The database is bound to the signing key (`checkKeyBinding` in `storage.go`); a foreign database is refused.
- Not built: helpers for client connections, replicas, partitions, NATS and Valkey (see [TECH_STACK.md](TECH_STACK.md), sections 4.2 and 4.3).

## 10. Jobs and periods

### 10.1 Master (`internal/master/jobs.go`)

| Job | Period | Purpose |
|---|---|---|
| `expire` | 30 s | Removes decisions that reached their expiry and notifies the streams of each zone once. |
| `list_refresh` | half of `list_validity` | New version of every zone, so the lists stay valid. |
| `flush_trust` | 1 min | Write trust values back to the database. |
| `retry` | 1 min | Repeat failed adjustments. |
| `own_addresses` | 10 min | Re-read the master's own addresses. |
| `known_services` | 24 h | Fetch the configured vendor and crawler lists (HTTPS only). |
| `prune` | 1 h | Strikes, outbox, removed decisions and old audit rows. |
| `server_cert` | 1 h | Renew the server certificate before it expires. |

### 10.2 Client

| Loop | Period | Where |
|---|---|---|
| Batch of signals | 1 to 5 s (`batch_interval_secs`) | `internal/client/loops.go` |
| Heartbeat with the enforcer report | 30 s (`master.heartbeat_interval_secs`) | `loops.go` |
| Protected-address refresh | 10 min; retry after 10 s | `internal/client/daemon.go` |
| Scenario file watch | every 2 s, and on SIGHUP | `internal/client/daemon.go`: `reloadLoop` |
| Enforcer tick | 5 s (`tick_secs`); protected set refresh 60 s (`protect_refresh_secs`) | `internal/enforce/run.go`: `tick` |
| Dry-run alarm | 300 s (`dry_run_alarm_interval_secs`) | `internal/enforce/core.go` |

## 11. Known limits

- Without `admin_listen` the master has no admin API, so zones, users, policies and client approvals cannot be made
  with `swarmblockctl`. See
  [SETUP.md](SETUP.md) and [STATUS.md](STATUS.md).
- The admin API also accepts classical key exchange from browsers (section 3, ADR-0028).
- Connection authentication rests on ML-DSA-65 alone, because the channel binding of the Rust version is gone. Signals
  are therefore not provable to a third party (ADR-0028).
- Pure-Go SQLite and polling of files are slower than the C and inotify variants. Not measured.
- Go builds with `CGO_ENABLED=0` have no race detector in production builds; races are checked with `go test -race`
  in the test container (see the Makefile).
