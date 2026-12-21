# swarmblock

swarmblock ist ein in Rust geschriebenes, CrowdSec-ähnliches **verteiltes IP-Blocklisten-System**.
Clients lesen Logs, melden Angriffsindizien (Signale) an einen Master, der sie über mehrere
unabhängige Clients hinweg bewertet (Quorum), daraus signierte Sperrentscheidungen (Decisions)
erzeugt und an alle Clients der Zone sowie an Remote-Bouncer (Cloudflare, AWS WAF, OPNsense)
verteilt. Master können sich gegenseitig als Peers anbinden (Föderation). Die gesamte
Kommunikation ist post-quantum-hybrid abgesichert (TLS 1.3 nur mit X25519MLKEM768, Signaturen
Ed25519 + ML-DSA-65).

> Status: Die Software ist im Aufbau. Was implementiert ist und was nur im Konzept steht, listet
> [docs/STATUS.md](docs/STATUS.md). Das Konzept (Zielbild) steht in
> [docs/TECH_STACK.md](docs/TECH_STACK.md).

## Komponenten

| Komponente | Crate / Verzeichnis | Binary | Aufgabe |
|---|---|---|---|
| Master | `crates/swarmblock-master` | `swarmblock-master` | Nimmt Signale an, bewertet sie, erzeugt und verteilt signierte Blocklisten; Enrollment, Admin-REST-API, Panel-Auslieferung, Peer-Föderation, Metriken |
| Client | `crates/swarmblock-client` | `swarmblock-client` (`daemon`, `enforcer`, `enroll`) | Linux-Host: liest Logs, erkennt Angriffe, setzt Blocklisten per nftables/iptables+ipset/ufw durch |
| Remote-Bouncer | `crates/swarmblock-bouncer` | `swarmblock-bouncer` (`run`, `enroll`) | Überträgt die Blockliste in Cloudflare, AWS WAF, OPNsense; optionaler Pull-Endpunkt |
| Admin-CLI | `crates/swarmblock-cli` | `swarmblockctl` | Bedienung der Admin-API (Zonen, Policies, Clients, Decisions, Peers, Tokens, Benutzer) |
| Kern | `crates/swarmblock-core`, `crates/swarmblock-proto` | (Bibliotheken) | Krypto, TLS, PKI, Scoring, signierte Blocklisten, Protokolldefinitionen |
| Webpanel | `web/` | statische SPA | React/TypeScript-Oberfläche für die Admin-API |

## Dokumentation

- [docs/ARCHITEKTUR.md](docs/ARCHITEKTUR.md): wie es funktioniert (Diagramme, Abläufe, Sicherheitsmodell)
- [docs/SETUP.md](docs/SETUP.md): Schritt-für-Schritt-Anleitung zum Aufsetzen
- [docs/STATUS.md](docs/STATUS.md): Implementierungsstand gegenüber dem Konzept
- [docs/TECH_STACK.md](docs/TECH_STACK.md): Konzept und Architekturentscheidungen
- [packaging/README.md](packaging/README.md): Docker-Compose und systemd für den Master
- [web/README.md](web/README.md): Webpanel (Entwicklung, Reverse-Proxy-Beispiele)

## Bauen und Testen

Es wird nichts auf dem Host installiert; alles läuft in Containern (Docker, z. B. über Colima).

```sh
make dev-image    # einmalig: Dev-Image (Rust, protoc, cmake, clang, nftables) bauen
make check        # cargo fmt --check und clippy (-D warnings)
make test         # cargo test --workspace
make nft-test     # nftables-Tests (benötigt CAP_NET_ADMIN im Container)
make web          # Webpanel: typecheck, lint, test, build, npm audit
make images       # Docker-Images: swarmblock-master, swarmblock-panel, swarmblock-master:panel, swarmblock-bouncer
make deny         # cargo-deny und cargo-audit
```

Release-Binaries und Images baut die CI (`.github/workflows/release.yml`). Details zum lokalen
Bauen von Release-Binaries stehen in [docs/SETUP.md](docs/SETUP.md).

## Lizenz

Dual-lizenziert unter [Apache-2.0](LICENSE-APACHE) oder [MIT](LICENSE-MIT), nach Wahl.
