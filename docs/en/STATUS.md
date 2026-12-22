English | [Deutsch](../de/STATUS.md)

# swarmblock – Implementation status

Comparison between the concept ([TECH_STACK.md](TECH_STACK.md)) and the code. Status: based on a
check of the sources on 2026-12-21. All paths are relative to `crates/` (for example
`swarmblock-master/src/peer/abuse.rs`). Line numbers are left out because they go out of date quickly.

Legend: **Implemented** · **Partial** · **Partly built** (code exists, a part is missing) ·
**Planned** (only in the concept, not in the code) · **Open** (implemented, but not tested against the real target).

## 1. Implemented

| Area | Status | Location |
|---|---|---|
| Master: `init`, `run`, `token create`, `api-token create`, `user create/reset-totp/disable`, `peer export`, `ca-export`, `scenario sign`, `scenario verify` | Implemented | `swarmblock-master/src/main.rs`, `scenario_pkg.rs` |
| Master configuration (TOML + `SWARMBLOCK_*` environment), validation | Implemented | `swarmblock-master/src/config.rs`, `examples/master.toml` |
| Keystore (encrypted files, passphrase from file/environment) | Implemented (file storage only) | `swarmblock-master/src/keystore.rs` |
| Persistence SQLite (WAL), embedded migrations | Implemented | `swarmblock-master/src/store/sqlite.rs`, `migrations/sqlite/` |
| Internal CA per master, client/bouncer/server certificates (Ed25519) | Implemented | `swarmblock-core/src/pki.rs`, `swarmblock-master/src/init.rs`, `identity.rs` |
| TLS 1.3 with X25519MLKEM768 for Swarmblock's own paths, hybrid channel binding, hybrid signatures (Ed25519 + ML-DSA-65). External paths prefer X25519MLKEM768 and fall back (see [ARCHITECTURE.md](ARCHITECTURE.md), 6.1) | Implemented | `swarmblock-core/src/tls.rs`, `channel_binding.rs`, `crypto.rs` |
| Enrollment with one-time token, CA pinning, proof of possession, approval (`pending` → `active`) | Implemented | `swarmblock-master/src/enroll.rs`, `token.rs`, `swarmblock-core/src/enroll_token.rs`, `swarmblock-client/src/enroll.rs`, `swarmblock-bouncer/src/enroll.rs` |
| Starting trust per client at approval (admin only, optional, `(0, max_trust]`), via API, `client approve --trust` and the panel | Implemented | `swarmblock-master/src/admin.rs` (`approve_client_with`), `api/handlers.rs`, `swarmblock-cli/src/cli.rs`, `web/src/pages/Clients.tsx` |
| Certificate renewal of clients, bouncers and the bouncer agent (renewal before expiry, proof of possession) and of the master server certificate | Implemented | `swarmblock-core/src/renewal.rs` (`request_renewal`), `swarmblock-master/src/service.rs` (`renew`), `identity.rs` (`renew_server_cert_if_due`) |
| gRPC data path: `PushSignals`, `Subscribe`, `Heartbeat` with limits, replay protection, trust deductions | Implemented | `swarmblock-master/src/service.rs`, `signals.rs`, `sessions.rs` |
| Scoring: dedup, decay, trust, quorum `k` with hysteresis, backoff TTL, IPv6 /64 aggregation, prefix aggregation | Implemented | `swarmblock-core/src/scoring.rs` |
| Signed blocklist (snapshot/delta/control), rollback protection, `valid_until` | Implemented | `swarmblock-core/src/blocklist.rs`, `swarmblock-master/src/service.rs` |
| Signed allowlist distribution: the master's allowlist (global and per zone) is part of the signed payload | Implemented | `swarmblock-core/src/blocklist.rs` (`master_allowlist`, `protected_with_allowlist`) |
| Dry run (master, zone, client/bouncer, local; OR-combined; fail-safe until the first control frame; `until`; alarm on expiry without master) | Implemented | `swarmblock-core/src/blocklist.rs` (`effective_dry_run`), `swarmblock-master/src/state.rs`, `swarmblock-client/src/enforce/mod.rs` |
| Allowlist/never-block (built in, configurable, via API). An allowlist change cuts existing blocks: fully covered blocks are withdrawn, partly covered blocks are replaced by the remaining parts; `admin_wide` blocks are only cut, never withdrawn (`allowlist_apply.rs`). Prefix limits | Implemented | `swarmblock-master/src/allowlist.rs`, `allowlist_apply.rs`, `swarmblock-core/src/net.rs`, `swarmblock-client/src/enforce/protect.rs` |
| Retroactive never-block (a new never-block entry is applied to blocks that already exist): on client approval, operator confirmation of a client address (`protect-address`), peer added or endpoint changed, changed DNS-resolved peer addresses and at startup, existing blocks are cut or withdrawn; `admin_wide` blocks are kept with an alarm. A client address change alone does not adjust existing blocks; it only raises an alarm | Implemented | `swarmblock-master/src/allowlist_apply.rs`, `state.rs`, `admin.rs`, `service.rs`, `peer/manage.rs`, `peer/federation.rs`, `access/aggregate.rs`, `signals.rs`, `tests/never_block_adjust.rs` |
| Admin unban of a banned access login identity (`POST /api/v1/access/bans/unban`) | Implemented | `swarmblock-master/src/api/access.rs` (`unban`) |
| Client daemon: sources file/journald/syslog, detection, outbox, reconnect, IPC | Implemented | `swarmblock-client/src/daemon.rs`, `detect.rs`, `source/`, `ipc.rs` |
| Log sources Docker, Kubernetes and CRI (container logs) | Implemented | `swarmblock-client/src/source/docker.rs`, `kubernetes.rs`, `cri.rs`; config `[sources.docker]`, `[sources.kubernetes]` |
| Syslog receiver with TLS and optional client certificate (`tls_cert_file`, `tls_key_file`, `tls_client_ca_file`, `tls_pq_only`) | Implemented | `swarmblock-client/src/source/syslog.rs` (`load_tls`), `daemon.rs`, `config.rs` |
| Scenario package: signing (`scenario sign`) and verification by the client (signed, version, rollback check) | Implemented | `swarmblock-master/src/scenario_pkg.rs` (`sign_scenarios`, `sign_cli`), `swarmblock-client/src/scenario.rs` |
| Client enforcer (privileged): self-check of signatures, own never-block set, limits, immediate blocks, dry run | Implemented | `swarmblock-client/src/enforce/` |
| Backends nftables, iptables+ipset | Implemented | `swarmblock-client/src/enforcer/nft.rs`, `ipset.rs` |
| Client `status` command: one read-only request to the enforcer, text or `--json` (backend, dry run, alarms, blocklist, counters, protected master addresses) | Implemented | `swarmblock-client/src/status.rs`, `src/main.rs`, `tests/status_cli.rs` |
| Backend ufw | Partial (experimental; at most 1000 entries, `enforcer/ufw.rs` `MAX_ENTRIES`; not with the hardened unit) | `swarmblock-client/src/enforcer/ufw.rs` |
| systemd units: master; client daemon (`swarmblockd`), enforcer and docker reader; bouncer. The bouncer agent has FreeBSD rc scripts instead of a systemd unit | Implemented | `packaging/systemd/` (master), `crates/swarmblock-client/packaging/systemd/`, `crates/swarmblock-bouncer/packaging/systemd/`, `crates/swarmblock-bouncer-agent/packaging/freebsd/` |
| Client packages (`.deb` and `.rpm`, x86_64 and aarch64) with a Woodpecker pipeline. Not yet run on a real server | Implemented (not yet run in CI on a real server) | `packaging/client/`, `.woodpecker/client-packages.yml` |
| Container images (master, master with panel, nginx panel, bouncer) pushed to the Forgejo registry `git.ar21.de/sebleh/` by a Woodpecker pipeline (`dev` and `v*` tags). Not yet run in CI | Implemented (not yet run in CI) | `docker/`, `.woodpecker/docker-images.yml`, `packaging/README.md` |
| Remote bouncer: check as for client, targets Cloudflare, AWS WAF (SigV4), OPNsense, rollback file, dry run | Open: implemented, **untested against real APIs** (mock tests) | `swarmblock-bouncer/src/target/` (`cloudflare.rs`, `aws.rs`, `sigv4.rs`, `opnsense.rs`, `mock.rs`), `engine.rs` |
| Bouncer agent: privilege separation (agent and privileged process), backends for FreeBSD pf and Windows Firewall, Linux test backend | Implemented; **pf and Windows only tested as command builders on Linux** (see `crates/swarmblock-bouncer-agent/README.md`) | `swarmblock-bouncer-agent/src/backend/pf.rs`, `backend/windows.rs`, `backend/mock.rs` |
| Pull endpoint (`/v1/snapshot`, `/v1/deltas`, `/v1/blocklist.txt`), bearer tokens, rate limits | Implemented | `swarmblock-bouncer/src/pull.rs`, `pull_tokens.rs` |
| Admin REST API `/api/v1` (zones, policy, clients, enrollment tokens, decisions, allowlists, statistics, audit, API tokens, users, peers, dry run), OpenAPI | Implemented | `swarmblock-master/src/api/server.rs`, `handlers.rs`, `openapi.rs` |
| Roles `viewer`/`operator`/`admin` with scope `master`/`zone:<id>` | Implemented | `swarmblock-master/src/admin.rs`, `api/auth.rs` |
| Panel users: password (Argon2id) + TOTP, sessions (cookie, CSRF), login blocks | Implemented | `swarmblock-master/src/users.rs`, `totp.rs`, `api/session.rs`, `api/guard.rs` |
| Web panel (dashboard, zones, clients, enrollment, decisions, allowlists, peers, API tokens, users, audit, master dry run), delivery by the master (`admin_panel_dir`) | Implemented | `web/`, `swarmblock-master/src/api/panel.rs` |
| `swarmblockctl` (all commands of the admin API, pinned CA, token from file/stdin/environment) | Implemented | `swarmblock-cli/src/cli.rs`, `conn.rs` |
| Peering: export/import of offers, pinning, peer listener (mTLS, PQ), envelopes with sequence/replay protection, dialer with backoff | Implemented | `swarmblock-master/src/peer/` (`offer.rs`, `service.rs`, `dialer.rs`, `receive.rs`, `registry.rs`) |
| Peer abuse: messages with reason `bad_signature`, `key_mismatch`, `malformed`, `too_large` or `too_many_entries` are counted per peer (other reasons are not counted); above the limit the peer is disconnected (cooldown) and loses trust, with an audit entry | Implemented | `swarmblock-master/src/peer/abuse.rs` (`enforce_abuse`, `is_invalid_reason`, `INVALID_THRESHOLD`, `COOLDOWN_MS`) |
| Federation: origin/hop signatures, accept/forward policy, quorum `k_peer`/`t_peer` with independence (`operator_id`), source limits, `apply`/`observe`/`none`, emergency stop, trust feedback | Implemented | `swarmblock-master/src/peer/federation.rs`, `quorum.rs`, `policy.rs`, `forward.rs`, `swarmblock-core/src/provenance.rs` |
| Community quorum option `community_counts_as_quorum` (zone policy, `peer`, default off): a community block counts as a full peer quorum on its own in that zone if the sender has role `upstream_community`, the origin equals the sender (not relayed, no provenance hops), the decision is not `single_source`, the source is community and the action is block, and the sender's trust `base_weight` is at least `t_peer`. The accept policy and never-block still apply | Implemented | `swarmblock-core/src/scoring.rs` (`PeerPolicy`), `swarmblock-master/src/peer/federation.rs` (`counts_as_community_quorum`, `adopt_verdict`), `web/src/pages/PolicyEditor.tsx` |
| Manual blocks to peers: sent only if the receiving master accepts the pseudo-scenario `manual` in its accept policy (empty scenario lists accept nothing) | Implemented | `swarmblock-master/src/peer/policy.rs` (`MANUAL_SCENARIO`) |
| Decision revocation to peers: signed by the origin master (`CTX_DECISION_REVOCATION`); only the origin may revoke | Implemented | `swarmblock-master/src/peer/revocation.rs` (`forward_revocations`, `handle_peer_revocation`) |
| Dispute of community decisions: automatic dispute with limits per operator, withdrawal of disputed decisions, withdrawal cooldown and penalty for contributors (`[community]`) | Implemented | `swarmblock-master/src/peer/hub.rs` (`auto_dispute_once`, `dispute_allowed`), `federation.rs` (`withdraw_peer_decisions`), `config.rs` |
| Peer aggregates: received from directly connected senders with an accept policy; evaluated, stored and used in scoring as external evidence | Implemented | `swarmblock-master/src/peer/aggregate.rs` (`handle_peer_aggregates`, `external_score`), `federation.rs` |
| Community key directory: a community master issues a signed directory of its sub-masters (`[community] enabled`) and sends it to them | Implemented | `swarmblock-master/src/peer/community.rs`, `directory.rs` |
| Community master role: consensus of sub-masters with its own quorum `k_c`, canary stage (`Observe` to peers with `canary = true`) | Implemented (`[community] enabled` only) | `swarmblock-master/src/peer/consensus.rs`, `community.rs`; tests in `swarmblock-master/tests/community.rs` |
| Access master and access portal: sign-up and login by email link or OIDC, access tokens, bans, cooldown, disposable domain list, public HTTPS listener | Implemented | `swarmblock-master/src/access/` (`accounts.rs`, `client.rs`, `identity.rs`, `join.rs`, `aggregate.rs`), `access/portal/` (`mail.rs`, `oidc.rs`, `listener.rs`, `http.rs`, `disposable.rs`) |
| OIDC login for the access portal (`issuer_url`, provider policy, target check, see SETUP 11a) | Implemented (access portal only) | `swarmblock-master/src/access/portal/oidc.rs` |
| Revocation list for removed clients/bouncers/peers (key ID, certificate serial number) in the master | Partial (local; certificate and key revocation to peers is planned, see section 3) | `swarmblock-master/src/admin.rs`, `peer/manage.rs`, `peer/resolver.rs` |
| Metrics (Prometheus), `/healthz`, audit log | Implemented | `swarmblock-master/src/metrics.rs`, `store` (audit) |
| Bouncer metrics | Implemented | `swarmblock-bouncer/src/metrics.rs` |
| Containers: Dockerfiles, Compose, nginx panel; `Makefile`; CI (fmt, clippy, tests, nft tests, web, cargo-deny); release workflow (binaries, SBOM, checksums/signatures) | Implemented | `docker/`, `packaging/`, `Makefile`, `.github/workflows/` |
| Report through the heartbeat: clients report their enforcer state to the master (memory only on the master); shown in the API client list, `swarmblockctl client show` and the panel Clients page | Implemented | `swarmblock-proto/proto/swarmblock/v1/client.proto` (`EnforcerReport`), `swarmblock-client/src/report.rs`, `swarmblock-master/src/enforcer_report.rs`, `daemon.rs`, `enforce/cases.rs` |
| E-mail canonicalization state check: the access portal refuses to start if the stored state of the canonicalization rules does not match the implementation or the configured rules; the rest of the master keeps running | Implemented | `swarmblock-master/src/access/identity.rs` (`check_canonical_email_state`), `access/portal/mod.rs` (`portal_may_start`) |
| Operator-confirmed client addresses: `protect-address` confirms a client's address and protects the blocks that cover it; `approve --expect-address` does the same at approval. A later address change raises `alarm.client_address_changed` (at most one per client and hour) and does not adjust existing blocks | Implemented | `swarmblock-master/src/state.rs` (`set_confirmed_address`, `alarm.client_address_changed`), `admin.rs`, `api/handlers.rs` (`protect-address`), `swarmblock-cli/src/commands.rs` (`--expect-address`) |
| Self-protection of the master (own interface addresses and default gateways are never blocked) | Implemented | `swarmblock-master/src/own_addresses.rs`, `state.rs` (`never_block_reason`), `jobs.rs` |
| Known services: vendor lists (CDNs, search-engine crawlers, root servers) over HTTPS with certificate verification, size limit (1 MiB), plausibility checks, adoption of small changes, confirmation of first downloads and of large changes (more than 20 % of entries or covered space, against the last confirmed list), entries kept apart from the API allowlist, daily refresh, `scope = "community"` feeds the community allowlist | Implemented (reverse/forward DNS verification of crawlers is not part of it, see section 3) | `swarmblock-master/src/known_services.rs`, `allowlist.rs`, `api/handlers.rs`, `swarmblockctl` (`known-service`) |
| Unsuspending a suspended client: back to `pending`; approval with the address check is required again; key and trust are kept; the remembered address is forgotten | Implemented | `swarmblock-master/src/admin.rs` (`unsuspend_client`), `api/handlers.rs`, `swarmblock-cli/src/commands.rs`, `web/src/pages/Clients.tsx` |
| Source of the community allowlist (root servers, large resolvers): a maintained source over HTTPS with checks, fed through `scope = "community"` of the known services | Implemented | `swarmblock-master/src/known_services.rs`, `peer/hub.rs` (`reload_community_allow`) |

## 2. Partly built (code exists, a part is missing)

| Item | Current state in the code |
|---|---|
| **Revocation of certificates and keys to peers** | Decision revocations are sent to peers (section 1). A message for revoking certificates or keys does not exist yet. `CTX_REVOCATION` is defined and reserved for this purpose, but not used. |
| **Alerting** (dry-run change, "bouncer not in sync") | Metrics and log alarms exist (`swarmblock_dry_run_active`). Nothing is sent to admins. |
| **Backend ufw** | Experimental, see section 1. |
| **Bouncer targets and bouncer agent backends** | Mock tests only (`swarmblock-bouncer/src/target/mock.rs`, `tests/e2e.rs`). pf and Windows are not tested on real systems. |

## 3. Planned / in the concept, not in the code

| Concept item (TECH_STACK.md) | Status | Location / note |
|---|---|---|
| Revocation of certificates and keys to peers | Planned | see section 2 |
| Reverse/forward DNS verification of search-engine crawlers (`hickory-resolver`, validating resolver) | Planned | not part of the known-service lists, which cover only the addresses the vendor publishes |
| OIDC login for the admin panel | Planned | The panel uses password + TOTP (`users.rs`). OIDC exists only for the access portal. |
| Large mode: PostgreSQL (`sqlx` postgres) | Planned | only `store/sqlite.rs`; no Postgres dependency |
| Large mode: NATS JetStream as bus | Planned | only the in-process bus (`swarmblock-master/src/bus.rs`, trait `DecisionBus`) |
| Large mode: Valkey/Redis for counters | Planned | not present |
| PKCS#11/HSM/secret manager for keys | Planned | only `FileKeyStore` |
| Proxy plugins for bouncers | Planned | not present; only the pull endpoint as interface |
| ASN database (`maxminddb`, ASN bonus/independence) | Planned | no dependency or integration; independence groups in scoring use the subnet (and an ASN field, if known), but without a database |
| Scenario distribution by the master to clients | Planned | Signing exists (`scenario sign`). Distribution is manual: the file is copied to the client and read via `scenario_package`. |
| Key rollover of the master key (old key signs new) | Planned | not present |
| Helm chart/Kustomize, Grafana dashboards | Planned | not present |
| Bouncer targets tested against real APIs | Open | only mock tests (`swarmblock-bouncer/src/target/mock.rs`, `tests/e2e.rs`) |
| OpenTelemetry traces (ADR-0018 chose them) | Planned | no code yet (no `opentelemetry` dependency in `crates/`); metrics and the audit log are implemented |

## 4. Known limitations in operation

- Master server certificate: 365 days; renewed when due (`renew_server_cert_if_due`, `identity.rs`).
- Client/bouncer certificates: default 7 days (1 h to 90 d); renewed by the client daemon and the bouncer before expiry (`request_renewal`).
- Without a scenario package the client daemon does not start. The package is created with `swarmblock-master scenario sign` and copied to the client by hand.
- `swarmblock-client enroll` must run as root (`master.pub` is root-owned); afterwards, make sure the permissions of the state directory are correct for the daemon user (see SETUP.md 8.2).
- The master has no Docker image for the client; the client is a Linux system service.
- There are no commands for changing the passphrase or for rotating the master key.
- The client packages are built and checked, but the Woodpecker pipeline has not yet been run on a real server.
