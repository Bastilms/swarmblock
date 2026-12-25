**Documentation:** quick start in [English](docs/en/QUICKSTART.md) · [Deutsch](docs/de/QUICKSTART.md) – [all documents in both languages](#documentation)

# swarmblock

swarmblock is a distributed **IP blocklist system**, similar to CrowdSec. Clients read logs on their hosts and report
signs of attack (signals) to a master. The master scores the signals per zone, requires a quorum of independent clients,
stores block decisions and sends a signed list to all clients of the zone and to remote bouncers (Cloudflare, AWS WAF,
OPNsense, and agents for FreeBSD pf and Windows Firewall). Masters can peer with each other, and small setups can join
through an access master. Lists and control frames are signed with hybrid signatures (Ed25519 AND ML-DSA-65), and
swarmblock's own connections use TLS 1.3 with X25519MLKEM768 only.

## How it works

```
 log files, journald, Docker, syslog ──> client daemon ──signals──> master (zone, quorum, decisions)
                                          │ detection with              │
                                          │ signed scenarios            │ signed lists, one version per zone
                                          v                             v
                                        enforcer ◄──────────────── client daemon   (nftables, iptables/ipset, ufw)
                                                                        remote bouncer ──> Cloudflare, AWS WAF, OPNsense
                                                                        bouncer agent  ──> FreeBSD pf, Windows Firewall
 masters ◄──────── peer federation (signed decisions, quorum per operator) ────────► other masters
```

A client never blocks on its own judgement alone: a local block is only immediate for clear attacks, has a short TTL,
and applies only on that host. The master decides for the zone. Each level decides for itself: decisions from other
masters are input, not commands. Protected addresses (own interfaces, the master, allowlists, known services) are never
blocked.

## State of the Go version

The code in branch `go` is a fresh rewrite in Go (ADR-0026). It is not compatible with installations, keys, databases
or protocols of the Rust version. Behaviour, limits and error reasons are carried over.

Working now:

- **Client** (Linux): daemon, enforcer with nftables (default), iptables with ipset, and ufw (experimental), Docker and
  Kubernetes log sources, journald, file and syslog sources.
- **Master**: enrollment, zones, quorum and decisions, signed lists and streams, protected addresses, known-service
  lists, certificate renewal, admin API with TOTP-protected users and API tokens, and the web panel.
  The master runs on SQLite, or on PostgreSQL with a standby master (SETUP, section 13).
- **Admin CLI** `swarmblockctl` for zones, clients, decisions, allowlists, statistics, audit and users.
- **Remote bouncer** for Cloudflare, AWS WAF and OPNsense, with a pull endpoint, and the **bouncer agent** for FreeBSD and
  Windows.
- **Federation** between masters, the **community master** with canary stage, and the **access master** with its portal,
  through which small masters join a community.

Planned: helpers for the large mode that serve client connections (ADR-0031), NATS JetStream and Valkey (part of the
tech stack, built after the rest), OIDC for the admin panel, and tracing, ASN data, HSM, proxy plugins, Helm and
Grafana. The exact state of each part is in [docs/en/STATUS.md](docs/en/STATUS.md).

The Rust version, release **v0.1.2**, is kept in branch `rust`.

## Quick start

Install the client from the packages (`.deb` or `.rpm`), set up the master with its configuration, and enroll the
client with a one-time token. Step by step, with the commands of the Go version:

- [Quick start](docs/en/QUICKSTART.md): a master in Docker with the web panel, and one client
- Master: [with Docker Compose](docs/en/MASTER-DOCKER.md) or [as a systemd service](docs/en/MASTER-SERVICE.md)
- [Client](docs/en/CLIENT.md): installation and configuration
- [Setup reference](docs/en/SETUP.md): zones, scenarios, operation, bouncers, peers, community master and access master
- [Deployment with Ansible](deploy/ansible/README.md) (English, [Deutsch](deploy/ansible/README.de.md)): master and clients from the package repository
- [packaging/README.md](packaging/README.md) – packaging, Docker Compose file and systemd units

The client needs no admin access; the master needs an administrator for zones and for approving clients.

## Building and testing

Nothing is installed on the host. Everything runs in containers; the host needs Docker (for example through Colima).

```sh
make check                          # gofmt, go vet, go test (golang container)
make race                           # race detector (CGO_ENABLED=1)
make vuln                           # govulncheck, pinned version
make build                          # static binaries for the Docker host platform in dist/bin
make web                            # web panel: typecheck, lint, tests, build, npm audit
make migrations                     # applied migrations unchanged since the last release tag (ADR-0020)
make images                         # master, master-panel and panel images
make lint-ci                        # Woodpecker lint, hadolint
make client-packages                # .deb and .rpm of swarmblock-client, x86_64 and aarch64
make client-packages-test           # static checks of the packages
make client-packages-install-test   # install tests in debian:12-slim and rockylinux:9
```

The Makefile header lists all targets. Woodpecker builds the packages and images (`.woodpecker/`). The tests and
checks do not run in a pipeline: run them with `make` before a release.

## Components

| Component | Location | Binary and commands | Task |
|---|---|---|---|
| Master | `cmd/swarmblock-master`, `internal/master` | `swarmblock-master init \| run \| scenario sign \| scenario verify \| token create \| api-token create \| peer export` | Receives signals, scores them per zone, issues decisions, sends signed lists, runs the admin API and the peers |
| Client | `cmd/swarmblock-client`, `internal/client`, `internal/enforce` | `swarmblock-client daemon \| enforcer \| enroll \| status \| docker-reader` | Reads logs, detects attacks, enforces the list on the host (Linux only) |
| Remote bouncer | `cmd/swarmblock-bouncer`, `internal/bouncer` | `swarmblock-bouncer run \| enroll \| status \| agent-token \| pull-token` | Writes the list to Cloudflare, AWS WAF and OPNsense; serves the pull endpoint |
| Bouncer agent | `internal/bouncer/agent` | `swarmblock-bouncer agent enroll \| fetch \| apply` | Applies the list on FreeBSD (pf) and Windows Firewall, with privilege separation |
| Admin CLI | `cmd/swarmblockctl`, `internal/ctl` | `swarmblockctl` | Operates the admin API |
| Web panel | `web/` | static files | Browser interface for the admin API; see [web/README.md](web/README.md) |
| Shared code | `internal/sign`, `internal/pki`, `internal/list`, `internal/scoring`, `internal/scenario`, `internal/store`, `internal/wire`, and others | libraries | Signatures, certificates, scoring, scenarios, storage, wire format |

## Documentation

Language: English or Deutsch. Both languages are kept in step: a change is made in both.

| Document | English | Deutsch |
|---|---|---|
| How the code works (processes, listeners, flows, storage, rules) | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [docs/de/ARCHITECTURE.md](docs/de/ARCHITECTURE.md) |
| Quick start (Docker master, one client) | [docs/en/QUICKSTART.md](docs/en/QUICKSTART.md) | [docs/de/QUICKSTART.md](docs/de/QUICKSTART.md) |
| Master with Docker Compose | [docs/en/MASTER-DOCKER.md](docs/en/MASTER-DOCKER.md) | [docs/de/MASTER-DOCKER.md](docs/de/MASTER-DOCKER.md) |
| Master as a systemd service | [docs/en/MASTER-SERVICE.md](docs/en/MASTER-SERVICE.md) | [docs/de/MASTER-SERVICE.md](docs/de/MASTER-SERVICE.md) |
| Client | [docs/en/CLIENT.md](docs/en/CLIENT.md) | [docs/de/CLIENT.md](docs/de/CLIENT.md) |
| Setup reference (zones, scenarios, operation, bouncers, peers) | [docs/en/SETUP.md](docs/en/SETUP.md) | [docs/de/SETUP.md](docs/de/SETUP.md) |
| Implementation status compared with the concept | [docs/en/STATUS.md](docs/en/STATUS.md) | [docs/de/STATUS.md](docs/de/STATUS.md) |
| Concept, tech stack and decisions | [docs/en/TECH_STACK.md](docs/en/TECH_STACK.md) | [docs/de/TECH_STACK.md](docs/de/TECH_STACK.md) |
| Docker Compose and systemd for the master | [packaging/README.md](packaging/README.md) | [packaging/README.de.md](packaging/README.de.md) |
| Scenarios and signed scenario packages | [scenarios/README.md](scenarios/README.md) | [scenarios/README.de.md](scenarios/README.de.md) |
| Web panel (development, delivery, reverse proxy) | [web/README.md](web/README.md) | [web/README.de.md](web/README.de.md) |
| Architecture decision records (MADR, English only) | [docs/adr/](docs/adr/README.md) | – |

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
