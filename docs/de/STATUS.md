[English](../en/STATUS.md) | Deutsch

# swarmblock – Implementierungsstand (Go)

Stand des Branches `go` am 25.12.2026. „Implementiert“ heißt: Der Code ist vorhanden, sein Paket hat Tests, und ein
Binary erreicht ihn. Pfade sind relativ zur Repository-Wurzel. Die Rust-Version (Release v0.1.2) liegt im Branch
`rust`; sie ist nicht die Referenz für den Stand des Go-Codes. Das Konzept steht in [TECH_STACK.md](TECH_STACK.md), die
Architektur des Codes in [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. Implementiert

| Teil | Code | Tests | Erreichbar über | Anmerkung |
|---|---|---|---|---|
| Wire-Format | `internal/wire/wire.go` | nein | alle Komponenten | JSON-Nachrichten, Pfade, Größenlimits |
| Hybride Signaturen | `internal/sign/sign.go` | ja | Master, Client, Bouncer | Ed25519 UND ML-DSA-65, Signatur-Kontexte |
| PKI und TLS | `internal/pki/` (`ca.go`, `tls.go`, `keystore.go`) | ja | Master, Client, Bouncer | interne CA, ML-DSA-65-Zertifikate, nur X25519MLKEM768, verschlüsselte Schlüsseldatei |
| Dateihilfen | `internal/fsutil/` | ja | alle | private Verzeichnisse, atomare Schreibvorgänge, Geheimnisdateien |
| Geschützte Mengen | `internal/netset/` | ja | Master, Enforcer | Präfixarithmetik, eingebaute Never-Block-Menge |
| Listen-Empfänger | `internal/list/` | ja | Client, Bouncer | Signatur, Version, `valid_until`, Steuerrahmen |
| Listenzustand | `internal/liststore/` | ja | Enforcer | dauerhafte Einträge, Dry-Run-Zustand |
| Bewertung | `internal/scoring/` | ja | Master | Policy, Score-Board, Trust-Werte, Decay |
| Szenarien | `internal/scenario/` | ja | Master (`scenario sign`, `scenario verify`), Client | Format, Validierung, signierte Pakete |
| Store (SQLite) | `internal/store/` | ja | Master | Schnittstelle `Store`; Migrationen 0001 bis 0008 sind im Baum: 0002 Outbox, 0003 Peers, 0004 Access-Master, 0005 Community-Entscheidungen, 0006 Community-Einträge in der Outbox, 0007 Mitgliedschaft bei einem Access-Master, 0008 Statistik-Verlauf und Programmversion des Clients. Outbox-Arten: `upsert`, `remove`, `dispute`, `community` |
| Store (PostgreSQL) | `internal/store/postgres.go`, `leader.go`, `migrations_pg/`; `internal/master/storage.go`, `keystore.go` | ja, mit Test-DSN | `swarmblock-master`, wenn `[postgres]` gesetzt ist | Hauptmaster und Standby über eine Leader-Sperre, Epoche gegen verspätete Schreibvorgänge ([SETUP.md](SETUP.md) Abschnitt 13) |
| Client-Identität | `internal/session/` | ja | Client | Identitätsschlüssel, Enrollment mit Token, TLS-Client |
| Client-Daemon | `internal/client/` (`daemon.go`, `loops.go`, `store.go`, `status.go`, `auth.go`) | ja | `swarmblock-client daemon`, `enroll`, `status` | Outbox, Offsets, Laden und Neuladen der Szenarien, Stream |
| Client-Quellen | `internal/client/source/` | ja | Client | Dateien, journald, Docker-Reader, Syslog, Kubernetes |
| Erkennung | `internal/client/detect/` | ja | Client | Szenarien auf den Logzeilen |
| Enforcer | `internal/enforce/` (`core.go`, `nft.go`, `ipset.go`, `ufw.go`, `ipc/`) | ja | `swarmblock-client enforcer` | nftables (Standard), iptables mit ipset, ufw (experimentell) |
| Docker-Log-Reader | `internal/client/source/dockerreader.go` | ja | `swarmblock-client docker-reader` | eigener Prozess mit Zugriff auf den Docker-Socket |
| Master-Kern | `internal/master/` (`signals.go`, `decisions.go`, `stream.go`, `enroll.go`, `heartbeat.go`, `jobs.go`, `protect.go`, `known.go`) | ja | `swarmblock-master run` | Signale, Decisions, Streams, Enrollment, Heartbeats, Jobs, Schutzregeln, bekannte Dienste, Zertifikatserneuerung |
| Master-Befehle | `cmd/swarmblock-master/main.go` | ja | `init`, `run`, `scenario sign`, `scenario verify`, `token create`, `api-token create`, `peer export` | |
| Admin-API | `internal/master/api/` | ja | `swarmblock-master run`, wenn `admin_listen` gesetzt ist | Routentabelle in `routes.go`; Benutzer mit TOTP, API-Tokens, Sitzungen, Audit, Zonen, Clients, Decisions, Allowlists, bekannte Dienste, Master-Dry-Run, Peers, Community (Status, Zurückziehen), Access-Konten, Statistik-Verlauf (`/zones/{zone}/series`, `/peer-series`: Zähler und Messwerte je Stunde für 30 Tage, `internal/master/stats*.go`) |
| Webpanel | `web/` | ja (Vitest) | statische Dateien, vom Admin-Listener ausgeliefert (`admin_panel_dir`) | React, TypeScript, Vite; Seiten ohne API-Routen siehe 2 |
| Admin-CLI | `cmd/swarmblockctl/`, `internal/ctl/` | ja | `swarmblockctl` | Zonen, Clients, Decisions, Allowlists, bekannte Dienste, Statistik, Audit, API-Tokens, Benutzer, Peers, Community-Status, Access-Konten. Beitritt zu einer Community und Austritt |
| Remote-Bouncer | `internal/bouncer/` (`engine.go`, `target.go`, `cloudflare.go`, `aws.go`, `opnsense.go`, `pull.go`, `metrics.go`) | ja | `swarmblock-bouncer run`, `enroll`, `status`, `agent-token`, `pull-token` | Cloudflare, AWS WAF, OPNsense; Pull-Endpunkt; Metriken auf Loopback |
| Bouncer-Agent | `internal/bouncer/agent/`, `internal/bouncer/agentproto/`, `internal/bouncer/agentserve.go` | ja | `swarmblock-bouncer agent enroll`, `fetch`, `apply` | Prozesse fetch und apply; Backends pf (FreeBSD) und Windows |
| Paketierung | `packaging/`, `docker/`, `.woodpecker/`, `Makefile` | statische Prüfungen, Installationstests | `make client-packages`, `make images`, `make check` | `.deb` und `.rpm` für Client und `swarmblockctl`; Images für Master, Panel und Bouncer |

## 2. Teilweise gebaut (Code vorhanden, ein Teil fehlt)

| Teil | Was vorhanden ist | Was fehlt | Wo nachsehen |
|---|---|---|---|
| Föderation (Peers) | Master-Seite: `internal/master/federation*.go`, von `run` gestartet, wenn `peer_listen` gesetzt ist oder der Master einen Peer anwählt. Decisions, Widerrufe, Einsprüche, Community-Versionen und Aggregate von Peers werden geprüft und verarbeitet (`federation_receive.go`, `federation_community.go`). Admin-Routen `/api/v1/peers` und `swarmblockctl peer ...`. Protokollhilfen in `internal/peer/`. Migration 0003. | Verzeichnis-Nachrichten werden angenommen und ignoriert: es gibt kein Schlüsselverzeichnis. | `internal/master/federation*.go`, `internal/peer/`, `internal/ctl/cmds_fed.go` |
| Community | Konsenskern `internal/community/` (Quorum je Szenario, Canary- und Block-Versionen, Einsprüche, Zurückziehen, Sperrfrist). Master-Seite in `federation_community.go`, Sub-Master-Seite als `upstream_community`. Admin-Routen `GET /api/v1/community` und `POST /api/v1/community/decisions/{id}/withdraw`; `swarmblockctl community status`; Panel-Seite „Community“. Beitritt eines Kleinstmasters über einen Access-Master: `community_link.go`, `POST` und `DELETE /api/v1/community/join`, `swarmblockctl community join` und `leave`. Migrationen 0005 bis 0007. | Kein Schlüsselverzeichnis; keine ASN-Gewichtung. | `internal/community/`, `internal/master/federation_community.go`, `internal/master/community*.go`, `internal/ctl/cmds_fed.go` |
| Access-Master und Portal | `internal/access/` (Konten, Kanonisierung von E-Mail-Adressen, Beitritts-Handler am Registrierungs-Listener, Stimmen und Vertrauensbuch), `internal/portal/` (E-Mail-Link, OIDC, Mail, Liste der Wegwerf-Domains, Seiten). `run` startet beides, wenn `[access]` aktiviert ist. Admin-Routen `/api/v1/access/...`, `swarmblockctl access ...` und die Panel-Seite für Access-Konten. Migration 0004. | E-Mail-Versand und OIDC sind nur mit Test-Servern geprüft, nicht mit echten Anbietern. | `internal/access/`, `internal/portal/`, `internal/master/access.go`, `internal/master/api/access.go` |
| Verteilung der Szenarien durch den Master | Der Master signiert ein Paket und sendet es im Stream (`SetScenarios`, `sendScenarios`); der Client speichert es in `state_dir/scenarios.pkg` und prüft es. | Verteilt wird mit `swarmblockctl scenario set` (`PUT /api/v1/scenarios`) oder über die Panel-Seite „Szenarien“. | `internal/master/admin_misc.go`, `internal/master/stream.go`, `internal/client/daemon.go` |
| Zonen anlegen und Freigabe | `Master.CreateZone`, `ApproveClient`, `SuspendClient`, `RemoveClient` | Admin-API-Routen für Zonen und Clients existieren. Ein frischer Master braucht eine Zone, angelegt mit `swarmblockctl zone create`; dafür ist ein API-Token aus `swarmblock-master api-token create` nötig. | `internal/master/admin_zone.go`, `internal/master/admin_clients.go` |
| Metriken | Prometheus-Text auf `metrics_listen` für den Master (14 Reihen in `internal/master/metrics.go`) und auf dem Loopback-Listener des Bouncers | Kein Metrik-Endpunkt für den Client; keine Reihen für den Dry-Run-Zustand oder „würde sperren“-Zähler | `internal/master/metrics.go`, `internal/bouncer/metrics.go` |
| Remote-Bouncer | Engine, Ziele, Pull-Endpunkt, Agent | Das Enrollment braucht eine Zone und ein von einem Administrator angelegtes Token | `internal/bouncer/` |

## 3. Geplant (nur im Konzept, noch nicht gebaut)

| Funktion | Reihenfolge | Anmerkung |
|---|---|---|
| Großer Modus: Helfer, die die Client-Verbindungen bedienen | nach dem Community-Mesh | PostgreSQL mit einem Hauptmaster und einem Standby ist gebaut (ADR-0031, [SETUP.md](SETUP.md) Abschnitt 13). Als Nächstes kommen die Helfer; sie brauchen den Bus. |
| Großer Modus: NATS JetStream hinter `Bus` | mit den Helfern | Zweite Implementierung von `master.Bus`. Heute gibt es nur den In-Prozess-Bus (`internal/master/bus.go`). |
| Großer Modus: Valkey für gemeinsame Zähler und Rate-Limits | mit den Helfern | Zähler und Rate-Limits liegen heute im Speicher. |
| Großer Modus: Secret-Manager oder HSM hinter `KeyStore` | nach dem Go-Kern | PKCS#11 steht nicht auf der Liste erlaubter Pakete (ADR-0029). Vorhanden ist nur die verschlüsselte Datei. |
| OIDC-Anmeldung für das Admin-Panel | später | ADR-0015. Nur das Access-Portal hat OIDC. |
| ASN-Datenbank für Diversität und Trust | später | Der GeoLite2-ASN-Leser braucht ein eigenes Paket und einen ADR (ADR-0029). Den ASN-Bonus gibt es noch nicht. |
| Tracing (OpenTelemetry) | später | Nicht auf der Liste erlaubter Pakete; braucht einen ADR. Logs laufen über `log/slog`. |
| Proxy-Plugins (nginx, Traefik, Envoy) | später | Der Pull-Endpunkt existiert; die Plugins nicht. |
| Helm-Chart und Kustomize | später | Nur für den großen Modus. |
| Grafana-Dashboards | später | Konfigurationsdateien im Repository; es gibt noch keine. |
| Fuzz-Tests und Property-Tests | mit der nächsten Testarbeit | Die `go test -fuzz`-Ziele fehlen noch. |
| DNS-Prüfung der Crawler bekannter Dienste | später | Reverse- und Forward-DNS über die Standardbibliothek. Vorhanden ist nur das Laden der Listen (`internal/master/known_fetch.go`). |
| Fallback-Pull der Snapshots über HTTPS | später | Vorhanden ist nur der Stream. |

Die Schnittstellen `Store`, `Bus` und `KeyStore` bleiben im Code für den großen Modus, wie ADR-0029 es verlangt.

## 4. Abweichungen zum Konzept und zu den Dokumenten

- `scenario sign` braucht kein `-version`: Ohne Angabe ist die Version die Unix-Zeit in Sekunden, wie in der
  Rust-Version (`cmd/swarmblock-master/main.go`). Eine Version, die nicht neuer ist als das Paket in `-out`, lehnt der
  Befehl ab.
- Die Standard-Listener des Masters sind `client_listen` `0.0.0.0:7443` und `enroll_listen` `0.0.0.0:7444`
  (`internal/master/config.go`). Das Master-Image öffnet dieselben Ports, zusätzlich 8443 für die Admin-API, wenn sie
  gesetzt ist. [ARCHITECTURE.md](ARCHITECTURE.md) nannte 8443 und 8444; das ist korrigiert.
- Die systemd-Unit lädt die Zugangsdaten `keystore_passphrase`, und der Master liest sie von dort
  (`internal/master/config.go`). Das war ein offener Punkt; er ist erledigt.
- Die Admin-API nimmt nur TLS 1.3 an und bevorzugt X25519MLKEM768, verlangt es aber nicht, weil Browser sie nutzen (ADR-0028).
- Signal-IDs sind 128-Bit-Zufallswerte in Hex (`internal/client/detect/detect.go`), nicht UUIDv7 wie in TECH_STACK 6.1 steht.
- Die Admin-API startet `run` nur, wenn `admin_listen` gesetzt ist. Ohne sie hat `swarmblockctl` keinen Master, mit dem
  er sprechen kann.
- Peering, bekannte Grenzen: Lässt ein weiterleitender Peer dieselbe Sperre immer wieder weg und liefert sie neu, entsteht
  jedes Mal ein neuer Eintrag, höchstens 100 pro Stunde und Peer. Zieht der Operator die Sperren eines Peers zurück, nachdem
  der Peer sie selbst weggelassen hat, können sie über einen anderen Peer zurückkommen. Nutzen zwei Master dieselbe
  Entscheidungs-ID, teilen sie sich eine Bestätigung.
