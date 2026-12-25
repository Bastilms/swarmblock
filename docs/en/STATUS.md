English | [Deutsch](../de/STATUS.md)

# swarmblock – Implementation status (Go)

State of branch `go` on 2026-12-25. "Implemented" means that the code exists, that its package has tests and that a
binary reaches it. Paths are relative to the repository root. The Rust version (release v0.1.2) is in branch `rust`;
it is not the reference for the state of the Go code. The concept is in [TECH_STACK.md](TECH_STACK.md), the
architecture of the code in [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. Implemented

| Part | Code | Tests | Reachable from | Remark |
|---|---|---|---|---|
| Wire format | `internal/wire/wire.go` | no | all components | JSON messages, paths, size limits |
| Hybrid signatures | `internal/sign/sign.go` | yes | master, client, bouncer | Ed25519 AND ML-DSA-65, signing contexts |
| PKI and TLS | `internal/pki/` (`ca.go`, `tls.go`, `keystore.go`) | yes | master, client, bouncer | internal CA, ML-DSA-65 certificates, X25519MLKEM768 only, encrypted key file |
| File helpers | `internal/fsutil/` | yes | all | private directories, atomic writes, secret files |
| Protected sets | `internal/netset/` | yes | master, enforcer | prefix arithmetic, built-in never-block set |
| List receiver | `internal/list/` | yes | client, bouncer | signature, version, `valid_until`, control frames |
| List state | `internal/liststore/` | yes | enforcer | persistent entries, dry-run state |
| Scoring | `internal/scoring/` | yes | master | policy, score board, trust values, decay |
| Scenarios | `internal/scenario/` | yes | master (`scenario sign`, `scenario verify`), client | format, validation, signed packages |
| Store (SQLite) | `internal/store/` | yes | master | `Store` interface; migrations 0001 to 0008 are in the tree: 0002 outbox, 0003 peers, 0004 access master, 0005 community decisions, 0006 community entries in the outbox, 0007 membership at an access master, 0008 statistics history and the client program version. Outbox kinds: `upsert`, `remove`, `dispute`, `community` |
| Store (PostgreSQL) | `internal/store/postgres.go`, `leader.go`, `migrations_pg/`; `internal/master/storage.go`, `keystore.go` | yes, with a test DSN | `swarmblock-master` when `[postgres]` is set | main master and standby through a leader lock, epoch against late writes ([SETUP.md](SETUP.md) section 13) |
| Client identity | `internal/session/` | yes | client | identity key, enrollment with a token, TLS client |
| Client daemon | `internal/client/` (`daemon.go`, `loops.go`, `store.go`, `status.go`, `auth.go`) | yes | `swarmblock-client daemon`, `enroll`, `status` | outbox, offsets, scenario loading and reload, stream |
| Client sources | `internal/client/source/` | yes | client | files, journald, Docker reader, syslog, Kubernetes |
| Detection | `internal/client/detect/` | yes | client | scenarios on the log lines |
| Enforcer | `internal/enforce/` (`core.go`, `nft.go`, `ipset.go`, `ufw.go`, `ipc/`) | yes | `swarmblock-client enforcer` | nftables (default), iptables with ipset, ufw (experimental) |
| Docker log reader | `internal/client/source/dockerreader.go` | yes | `swarmblock-client docker-reader` | separate process with Docker socket access |
| Master core | `internal/master/` (`signals.go`, `decisions.go`, `stream.go`, `enroll.go`, `heartbeat.go`, `jobs.go`, `protect.go`, `known.go`) | yes | `swarmblock-master run` | signals, decisions, streams, enrollment, heartbeats, jobs, protection, known services, certificate renewal |
| Master commands | `cmd/swarmblock-master/main.go` | yes | `init`, `run`, `scenario sign`, `scenario verify`, `token create`, `api-token create`, `peer export` | |
| Admin API | `internal/master/api/` | yes | `swarmblock-master run` when `admin_listen` is set | route table in `routes.go`; users with TOTP, API tokens, sessions, audit, zones, clients, decisions, allowlists, known services, master dry run, peers, community (status, withdrawal), access accounts, statistics history (`/zones/{zone}/series`, `/peer-series`: counters and gauges per hour for 30 days, `internal/master/stats*.go`) |
| Web panel | `web/` | yes (Vitest) | static files served by the admin listener (`admin_panel_dir`) | React, TypeScript, Vite; see 2 for the pages without API routes |
| Admin CLI | `cmd/swarmblockctl/`, `internal/ctl/` | yes | `swarmblockctl` | zones, clients, decisions, allowlists, known services, stats, audit, API tokens, users, peers, community status, access accounts. joining and leaving a community |
| Remote bouncer | `internal/bouncer/` (`engine.go`, `target.go`, `cloudflare.go`, `aws.go`, `opnsense.go`, `pull.go`, `metrics.go`) | yes | `swarmblock-bouncer run`, `enroll`, `status`, `agent-token`, `pull-token` | Cloudflare, AWS WAF, OPNsense; pull endpoint; loopback metrics |
| Bouncer agent | `internal/bouncer/agent/`, `internal/bouncer/agentproto/`, `internal/bouncer/agentserve.go` | yes | `swarmblock-bouncer agent enroll`, `fetch`, `apply` | fetch and apply processes; pf (FreeBSD) and Windows backends |
| Packaging | `packaging/`, `docker/`, `.woodpecker/`, `Makefile` | static checks, install tests | `make client-packages`, `make images`, `make check` | `.deb` and `.rpm` for the client and `swarmblockctl`; images for master, panel and bouncer |

## 2. Partly built (code exists, a part is missing)

| Part | What exists | What is missing | Where to look |
|---|---|---|---|
| Federation (peers) | Master side: `internal/master/federation*.go`, started by `run` when `peer_listen` is set or when the master dials a peer. Decisions, revocations, disputes, community versions and aggregates from peers are checked and handled (`federation_receive.go`, `federation_community.go`). Admin routes `/api/v1/peers` and `swarmblockctl peer ...`. Protocol helpers in `internal/peer/`. Migration 0003. | Directory messages are received and ignored: there is no key directory. | `internal/master/federation*.go`, `internal/peer/`, `internal/ctl/cmds_fed.go` |
| Community | Consensus core `internal/community/` (per-scenario quorum, canary and block versions, disputes, withdrawal, cooldown). Master side in `federation_community.go`, sub-master side as `upstream_community`. Admin routes `GET /api/v1/community` and `POST /api/v1/community/decisions/{id}/withdraw`; `swarmblockctl community status`; panel page "Community". Join of a small master through an access master: `community_link.go`, `POST` and `DELETE /api/v1/community/join`, `swarmblockctl community join` and `leave`. Migrations 0005 to 0007. | No key directory; no ASN weighting. | `internal/community/`, `internal/master/federation_community.go`, `internal/master/community*.go`, `internal/ctl/cmds_fed.go` |
| Access master and portal | `internal/access/` (accounts, e-mail canonicalisation, join handler on the enrollment listener, votes and trust ledger), `internal/portal/` (e-mail link, OIDC, mail, disposable-domain list, pages). `run` starts both when `[access]` is enabled. Admin routes `/api/v1/access/...`, `swarmblockctl access ...` and the panel page "Access-Accounts". Migration 0004. | E-mail delivery and OIDC are tested with test servers only, not with real providers. | `internal/access/`, `internal/portal/`, `internal/master/access.go`, `internal/master/api/access.go` |
| Scenario distribution by the master | The master signs a package and sends it in the stream (`SetScenarios`, `sendScenarios`); the client stores it in `state_dir/scenarios.pkg` and checks it. | Distribution uses `swarmblockctl scenario set` (`PUT /api/v1/scenarios`), or the panel page "Szenarien". | `internal/master/admin_misc.go`, `internal/master/stream.go`, `internal/client/daemon.go` |
| Zone creation and approval | `Master.CreateZone`, `ApproveClient`, `SuspendClient`, `RemoveClient` | Admin API routes exist for zones and clients; a fresh master needs a zone created through `swarmblockctl zone create`, which needs an API token from `swarmblock-master api-token create`. | `internal/master/admin_zone.go`, `internal/master/admin_clients.go` |
| Metrics | Prometheus text on `metrics_listen` for the master (14 series in `internal/master/metrics.go`) and on the bouncer's loopback listener | No metrics endpoint for the client; no series for dry-run state or "would block" counts | `internal/master/metrics.go`, `internal/bouncer/metrics.go` |
| Remote bouncer | Engine, targets, pull endpoint, agent | Enrollment needs a zone and a token created by an admin | `internal/bouncer/` |

## 3. Planned (concept, not yet built)

| Feature | Order | Remark |
|---|---|---|
| Large mode: helpers that serve the client connections | after the community mesh | PostgreSQL with one main master and a standby is built (ADR-0031, [SETUP.md](SETUP.md) section 13). Helpers come next; they need the bus. |
| Large mode: NATS JetStream behind `Bus` | with the helpers | Second implementation of `master.Bus`. Only the in-process bus exists today (`internal/master/bus.go`). |
| Large mode: Valkey for shared counters and rate limits | with the helpers | Counters and rate limits are in memory today. |
| Large mode: secret manager or HSM behind `KeyStore` | after the Go core | PKCS#11 is not on the list of allowed packages (ADR-0029). Only the encrypted file exists. |
| OIDC login for the admin panel | later | ADR-0015. Only the access portal has OIDC. |
| ASN database for diversity and trust | later | GeoLite2-ASN reader needs its own package and an ADR (ADR-0029). The ASN bonus does not exist. |
| Tracing (OpenTelemetry) | later | Not on the list of allowed packages; needs an ADR. Logs use `log/slog`. |
| Proxy plugins (nginx, Traefik, Envoy) | later | The pull endpoint exists; the plugins do not. |
| Helm chart and Kustomize | later | For the large mode only. |
| Grafana dashboards | later | Configuration files in the repository; none exist yet. |
| Fuzz tests and property tests | with the next test work | `go test -fuzz` targets do not exist yet. |
| DNS verification of known-service crawlers | later | Reverse and forward DNS through the standard library. Only the list fetch exists (`internal/master/known_fetch.go`). |
| Fallback pull of snapshots over HTTPS | later | Only the stream exists. |

The interfaces `Store`, `Bus` and `KeyStore` stay in the code for the large mode, as ADR-0029 requires.

## 4. Known differences to the concept and to the documents

- `scenario sign` needs no `-version`: without it the version is the Unix time in seconds, as in the Rust version
  (`cmd/swarmblock-master/main.go`). It refuses a version that is not newer than the package already in `-out`.
- The master's default listeners are `client_listen` `0.0.0.0:7443` and `enroll_listen` `0.0.0.0:7444`
  (`internal/master/config.go`). The master image exposes the same ports, plus 8443 for the admin API when it is set.
  [ARCHITECTURE.md](ARCHITECTURE.md) had 8443 and 8444 and is corrected.
- The systemd unit loads the credential `keystore_passphrase`, and the master reads it from there
  (`internal/master/config.go`). This was an open point; it is resolved.
- The admin API accepts TLS 1.3 only and prefers X25519MLKEM768 but does not require it, because browsers use it (ADR-0028).
- Signal IDs are 128-bit random values in hex (`internal/client/detect/detect.go`), not UUIDv7 as TECH_STACK 6.1 says.
- The admin API is started by `run` only when `admin_listen` is set. Without it, the commands of `swarmblockctl` have
  no master to talk to.
- Peering, known limits: a relaying peer that keeps dropping and delivering the same block again creates a new entry each
  time, at most 100 per hour and peer. If the operator withdraws the blocks of a peer after that peer dropped them itself,
  they can come back through another peer. If two masters use the same decision ID, they share one confirmation.
