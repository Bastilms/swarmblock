**Documentation:** [English](docs/en/SETUP.md) · [Deutsch](docs/de/SETUP.md) – [all documents in both languages](#documentation)

# swarmblock

swarmblock is a distributed **IP blocklist system** written in Rust, similar to CrowdSec.
Clients read logs and report signs of attack (signals) to a master. The master evaluates them
across several independent clients (quorum), creates signed block decisions from them, and
distributes them to all clients of the zone and to remote bouncers (Cloudflare, AWS WAF,
OPNsense). Masters can connect to each other as peers (federation). All communication is
protected with post-quantum hybrid cryptography: swarmblock's own connections use TLS 1.3 with
X25519MLKEM768 only, and their signatures are hybrid (Ed25519 + ML-DSA-65). External connections
(syslog senders by default, the access portal for browsers, SMTP, OIDC providers) prefer
X25519MLKEM768 and fall back to classical key exchange when the other side does not offer it.

> Status: The software is under construction. [docs/en/STATUS.md](docs/en/STATUS.md) lists what is
> implemented and what exists only as a concept. The concept (target picture) is in
> [docs/en/TECH_STACK.md](docs/en/TECH_STACK.md).

## Components

| Component | Crate / directory | Binary | Task |
|---|---|---|---|
| Master | `crates/swarmblock-master` | `swarmblock-master` | Receives signals, evaluates them, creates and distributes signed blocklists; enrollment, admin REST API, panel delivery, peer federation, metrics |
| Client | `crates/swarmblock-client` | `swarmblock-client` (`daemon`, `enforcer`, `enroll`, `status`, `docker-reader`) | Linux host: reads logs, detects attacks, enforces blocklists via nftables/iptables+ipset/ufw |
| Remote bouncer | `crates/swarmblock-bouncer` | `swarmblock-bouncer` (`run`, `enroll`, `agent`, `pull-token`) | Transfers the blocklist to Cloudflare, AWS WAF, OPNsense; optional pull endpoint |
| Bouncer agent | `crates/swarmblock-bouncer-agent` | `swarmblock-bouncer-agent` | Applies the blocklist on FreeBSD (pf) and Windows Firewall, with privilege separation between agent and privileged process |
| Admin CLI | `crates/swarmblock-cli` | `swarmblockctl` | Operation of the admin API (zones, policies, clients, decisions, peers, tokens, users) |
| Core | `crates/swarmblock-core`, `crates/swarmblock-proto` | (libraries) | Cryptography, TLS, PKI, scoring, signed blocklists, protocol definitions |
| Scenarios | `crates/swarmblock-scenario` | (library) | Scenario format and rules, shared by master (`scenario sign`/`verify`) and client; signed scenario packages |
| Web panel | `web/` | static SPA | React/TypeScript interface for the admin API |

## Documentation

Language: English or Deutsch. Both languages are kept in step: a change is made in both.

| Document | English | Deutsch |
|---|---|---|
| How it works (diagrams, flows, security model) | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [docs/de/ARCHITECTURE.md](docs/de/ARCHITECTURE.md) |
| Setup, step by step | [docs/en/SETUP.md](docs/en/SETUP.md) | [docs/de/SETUP.md](docs/de/SETUP.md) |
| Implementation status compared with the concept | [docs/en/STATUS.md](docs/en/STATUS.md) | [docs/de/STATUS.md](docs/de/STATUS.md) |
| Concept and architecture decisions | [docs/en/TECH_STACK.md](docs/en/TECH_STACK.md) | [docs/de/TECH_STACK.md](docs/de/TECH_STACK.md) |
| Docker Compose and systemd for the master | [packaging/README.md](packaging/README.md) | [packaging/README.de.md](packaging/README.de.md) |
| Scenarios and signed scenario packages | [scenarios/README.md](scenarios/README.md) | [scenarios/README.de.md](scenarios/README.de.md) |
| Web panel (development, reverse proxy examples) | [web/README.md](web/README.md) | [web/README.de.md](web/README.de.md) |
| Bouncer agent (FreeBSD pf, Windows Firewall) | [crates/swarmblock-bouncer-agent/README.md](crates/swarmblock-bouncer-agent/README.md) | [crates/swarmblock-bouncer-agent/README.de.md](crates/swarmblock-bouncer-agent/README.de.md) |
| Architecture decision records (MADR) | [docs/adr/](docs/adr/) (English only) | – |

## Building and testing

Nothing is installed on the host; everything runs in containers (Docker, e.g. via Colima).

```sh
make dev-image    # once: build the dev image (Rust, protoc, cmake, clang, nftables)
make check        # cargo fmt --check and clippy (-D warnings)
make test         # cargo test --workspace
make nft-test     # nftables tests (requires CAP_NET_ADMIN in the container)
make web          # web panel: typecheck, lint, test, build, npm audit
make images       # Docker images: swarmblock-master, swarmblock-panel, swarmblock-master:panel, swarmblock-bouncer
make deny         # cargo-deny and cargo-audit
```

The GitHub workflow `.github/workflows/release.yml` builds the release binaries and pushes the images to GHCR
(`ghcr.io`). Details on building release binaries locally are in [docs/en/SETUP.md](docs/en/SETUP.md).
The Woodpecker pipeline `.woodpecker/client-packages.yml` builds the client packages (`.deb` and `.rpm`), and
`.woodpecker/docker-images.yml` pushes the master, panel and bouncer images to the Forgejo container registry
`git.ar21.de/sebleh/`.

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
