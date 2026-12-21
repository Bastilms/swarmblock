# swarmblock – Implementierungsstand

Abgleich zwischen dem Konzept ([TECH_STACK.md](TECH_STACK.md)) und dem Code. Stand: Auswertung der
Quellen am Tag der Erstellung. „Fundstelle“ verweist auf den Code, „nicht vorhanden“ heißt: im
Repository nicht gefunden (kein Treffer in `crates/` und `web/`). Zeilennummern fehlen bewusst, sie
veralten schnell.

Legende: **Implementiert** · **Teilweise** · **In Arbeit** (wird gerade gebaut, nicht fertig) ·
**Geplant** (nur im Konzept, nicht vorhanden).

## 1. Implementiert

| Bereich | Stand | Fundstelle |
|---|---|---|
| Master: `init`, `run`, `token create`, `api-token create`, `user create/reset-totp/disable`, `peer export`, `ca-export` | Implementiert | `crates/swarmblock-master/src/main.rs` |
| Master-Konfiguration (TOML + `SWARMBLOCK_*`-Umgebung), Validierung | Implementiert | `crates/swarmblock-master/src/config.rs`, `examples/master.toml` |
| Keystore (verschlüsselte Dateien, Passphrase aus Datei/Umgebung) | Implementiert (nur Dateispeicher) | `crates/swarmblock-master/src/keystore.rs` |
| Persistenz SQLite (WAL), eingebettete Migrationen | Implementiert | `crates/swarmblock-master/src/store/sqlite.rs`, `migrations/sqlite/` |
| Interne CA je Master, Client-/Bouncer-/Server-Zertifikate (Ed25519) | Implementiert | `swarmblock-core/src/pki.rs`, `master/src/init.rs`, `identity.rs` |
| TLS 1.3 nur X25519MLKEM768, hybride Kanalbindung, hybride Signaturen (Ed25519 + ML-DSA-65) | Implementiert | `swarmblock-core/src/tls.rs`, `channel_binding.rs`, `crypto.rs` |
| Enrollment mit Einmal-Token, CA-Pinning, Proof-of-Possession, Freigabe (`pending` → `active`) | Implementiert | `master/src/enroll.rs`, `token.rs`, `swarmblock-core/src/enroll_token.rs`, `client/src/enroll.rs`, `bouncer/src/enroll.rs` |
| gRPC-Datenpfad: `PushSignals`, `Subscribe`, `Heartbeat` mit Limits, Replay-Schutz, Trust-Abzügen | Implementiert | `master/src/service.rs`, `signals.rs`, `sessions.rs` |
| Scoring: Dedup, Zerfall, Trust, Quorum `k` mit Hysterese, Backoff-TTL, IPv6-/64-Aggregation, Präfix-Aggregation | Implementiert | `swarmblock-core/src/scoring.rs` |
| Signierte Blockliste (Snapshot/Delta/Control), Rollback-Schutz, `valid_until` | Implementiert | `swarmblock-core/src/blocklist.rs`, `master/src/service.rs` |
| Dry-Run (Master, Zone, Client/Bouncer, lokal; ODER-Verknüpfung; fail-safe bis zum ersten Control-Frame; `until`; Alarm bei Ablauf ohne Master) | Implementiert | `swarmblock-core/src/blocklist.rs` (`effective_dry_run`), `master/src/state.rs`, `client/src/enforce/mod.rs` |
| Allowlist/Never-Block (eingebaut, konfigurierbar, per API, Ausschneiden manueller Blocks), Präfix-Grenzen | Implementiert | `master/src/allowlist.rs`, `swarmblock-core/src/net.rs`, `enforce/protect.rs` |
| Client-Daemon: Quellen Datei/journald/Syslog-TCP, Erkennung, Outbox, Reconnect, IPC | Implementiert | `client/src/daemon.rs`, `detect.rs`, `source/`, `ipc.rs` |
| Client-Enforcer (privilegiert): Selbstprüfung der Signaturen, eigene Never-Block-Menge, Limits, Sofortsperren, Dry-Run | Implementiert | `client/src/enforce/` |
| Backends nftables, iptables+ipset | Implementiert | `client/src/enforcer/nft.rs`, `ipset.rs` |
| Backend ufw | Teilweise (experimentell, kleine Obergrenze, nicht mit gehärteter Unit) | `client/src/enforcer/ufw.rs` |
| systemd-Units (Master, Daemon, Enforcer, Bouncer) | Implementiert | `packaging/systemd/`, `crates/*/packaging/systemd/` |
| Remote-Bouncer: Prüfung wie Client, Ziele Cloudflare, AWS WAF (SigV4), OPNsense, Rollback-Datei, Dry-Run | Implementiert, **gegen echte APIs ungetestet** (Mock-Tests) | `crates/swarmblock-bouncer/src/` (`target/`, `engine.rs`) |
| Pull-Endpunkt (`/v1/snapshot`, `/v1/deltas`, `/v1/blocklist.txt`), Bearer-Tokens, Rate-Limits | Implementiert | `bouncer/src/pull.rs` |
| Admin-REST-API `/api/v1` (Zonen, Policy, Clients, Enrollment-Tokens, Decisions, Allowlists, Statistik, Audit, API-Tokens, Benutzer, Peers, Dry-Run), OpenAPI | Implementiert | `master/src/api/server.rs`, `handlers.rs`, `openapi.rs` |
| Rollen `viewer`/`operator`/`admin` mit Geltungsbereich `master`/`zone:<id>` | Implementiert | `master/src/admin.rs`, `api/auth.rs` |
| Panel-Benutzer: Passwort (Argon2id) + TOTP, Sessions (Cookie, CSRF), Login-Sperren | Implementiert | `master/src/users.rs`, `totp.rs`, `api/session.rs`, `guard.rs` |
| Webpanel (Dashboard, Zonen, Clients, Enrollment, Decisions, Allowlists, Peers, API-Tokens, Benutzer, Audit, Master-Dry-Run), Auslieferung durch den Master (`admin_panel_dir`) | Implementiert | `web/`, `master/src/api/panel.rs` |
| `swarmblockctl` (alle Befehle der Admin-API, gepinnte CA, Token aus Datei/stdin/Umgebung) | Implementiert | `crates/swarmblock-cli/src/cli.rs`, `conn.rs` |
| Peering: Angebot exportieren/importieren, Pinning, Peer-Listener (mTLS, PQ), Hüllen mit Sequenz/Replay-Schutz, Dialer mit Backoff | Implementiert | `master/src/peer/` (`offer.rs`, `service.rs`, `dialer.rs`, `receive.rs`, `registry.rs`) |
| Föderation: Origin-/Hop-Signaturen, Annahme-/Weiterleitungs-Policy, Quorum `k_peer`/`t_peer` mit Unabhängigkeit (`operator_id`), Quellen-Limits, `apply`/`observe`/`none`, Not-Aus, Trust-Rückkopplung | Implementiert | `master/src/peer/federation.rs`, `quorum.rs`, `policy.rs`, `forward.rs`, `swarmblock-core/src/provenance.rs` |
| Sperrliste (Widerruf) für entfernte Clients/Bouncer/Peers (Schlüssel-ID, Zertifikat-Seriennummer) im Master | Teilweise (lokal; Verteilung siehe „In Arbeit“) | `master/src/admin.rs`, `peer/manage.rs`, `peer/resolver.rs` |
| Metriken (Prometheus), `/healthz`, Audit-Log | Implementiert | `master/src/metrics.rs`, `store` (Audit) |
| Bouncer-Metriken | Implementiert | `bouncer/src/metrics.rs` |
| Container: Dockerfiles, Compose, nginx-Panel; `Makefile`; CI (fmt, clippy, Tests, nft-Tests, Web, cargo-deny/audit); Release-Workflow (Binaries, Images, SBOM, Prüfsummen/Signaturen) | Implementiert | `docker/`, `packaging/`, `Makefile`, `.github/workflows/` |

## 2. In Arbeit (nicht fertig)

Diese drei Punkte werden gerade parallel entwickelt. Vorhandene Bausteine im Code (z. B. das
Kontext-Label `CTX_REVOCATION`, der Nachrichtentyp `AggregateBatch`, die Schnittstelle `KeyDirectory`)
sind noch **nicht** funktionsfähig angebunden und dürfen nicht als fertige Funktion verstanden werden.

| Punkt | Aktueller Stand im Code |
|---|---|
| **Widerruf (Revocation) an Peers** | Lokale Sperrliste vorhanden. Eine hybrid signierte Widerrufsnachricht an Peers (Konzept 2.3) gibt es nicht; `CTX_REVOCATION` ist definiert, wird aber noch nicht verwendet. Auch die Verteilung der Sperrliste an Bouncer/Pull-Endpunkt ist nicht umgesetzt. |
| **Peer-Aggregate** | Der Empfang erkennt `AggregateBatch`, verwirft Aggregate aber vor jeder Ablage als `unsupported` (`master/src/peer/receive.rs`). |
| **Community-Schlüsselverzeichnis** | Nur die Schnittstelle `KeyDirectory` mit der Peer-Tabelle als Implementierung (`master/src/peer/directory.rs`); ein signiertes Verzeichnis eines Community-Masters existiert nicht. |

## 3. Geplant / im Konzept, nicht im Code

| Konzeptpunkt (TECH_STACK.md) | Stand | Fundstelle / Hinweis |
|---|---|---|
| Community-Master-Rolle (aggregiert Sub-Master, Konsens-Blockliste nach unten), Community-Quorum | Geplant | Peer-Rollen `upstream_community`/`downstream_submaster` sind nur Felder der Peer-Tabelle; keine Community-Logik. `DecisionSource::Community` nur im Protokoll (`decision.proto`). |
| Canary (`ACTION_OBSERVE`), Canary-Konsens, Dispute/Widerspruch | Geplant | `Action::Observe` und der Filter `observe` existieren nur als Datentyp; keine Canary-/Dispute-Logik im Master. |
| Access-Master / Access-Portal / Small-Setup-Upstream | Geplant | nicht vorhanden |
| Large-Modus: PostgreSQL (`sqlx` postgres) | Geplant | nur `store/sqlite.rs`; keine Postgres-Abhängigkeit |
| Large-Modus: NATS JetStream als Bus | Geplant | nur In-Process-Bus (`master/src/bus.rs`, Trait `DecisionBus`) |
| Large-Modus: Valkey/Redis für Zähler | Geplant | nicht vorhanden |
| OIDC-Login (Panel/Access) | Geplant | nicht vorhanden (`web/README.md`: „Kein OIDC-Login“) |
| PKCS#11/HSM/Secret-Manager für Schlüssel | Geplant | nur `FileKeyStore` |
| Bouncer-Agent (FreeBSD pf, Windows-Firewall), Proxy-Plugins | Geplant | nicht vorhanden; nur Pull-Endpunkt als Schnittstelle |
| ASN-Datenbank (`maxminddb`, ASN-Bonus/Unabhängigkeit) | Geplant | keine Abhängigkeit/Anbindung; Unabhängigkeitsgruppen im Scoring nutzen Subnetz (und ein ASN-Feld, falls bekannt), aber ohne Datenbank |
| Log-Quellen Docker/Kubernetes-Container | Geplant | `client/src/source/` enthält nur `file`, `journald`, `syslog` |
| Syslog mit TLS/Client-Zertifikat | Teilweise | Empfänger kann TLS (`source/syslog.rs`), der Daemon bindet ihn aber ohne TLS (`daemon.rs`); in `client.toml` nicht konfigurierbar |
| Szenario-Verteilung durch den Master (signierte Szenario-Pakete) | Geplant | Der Client verlangt ein signiertes Paket (`client/src/scenario.rs`, `daemon.rs`); Master und CLI erzeugen/verteilen keines, kein Signier-Werkzeug (nur `testutil.rs`) |
| Zertifikatsrotation/-erneuerung (Server, Client, Bouncer) über die Enrollment-API | Geplant | Serverzertifikat 365 Tage fest (`init.rs`: `SERVER_CERT_VALIDITY`); `ensure_peer_capable_cert` stellt nur bei fehlendem `clientAuth`/Schlüsselmismatch neu aus; Client-/Bouncer-Zertifikate (`cert_validity_client`, Standard 7 Tage) haben keine Erneuerung |
| Key-Rollover des Master-Schlüssels (alter Schlüssel signiert neuen) | Geplant | nicht vorhanden |
| Alarmierung (Dry-Run-Wechsel, „Bouncer nicht synchron“) an Admins | Teilweise | Metriken und Log-Alarme vorhanden (`swarmblock_dry_run_active`), kein Versand an Admins |
| Helm-Chart/Kustomize, Grafana-Dashboards | Geplant | nicht vorhanden |
| Bouncer-Ziele gegen echte APIs getestet | Offen | nur Mock-Tests (`bouncer/src/target/mock.rs`, `tests/e2e.rs`) |

## 4. Bekannte Einschränkungen im Betrieb

- Server-Zertifikat des Masters: 365 Tage, keine automatische Erneuerung.
- Client-/Bouncer-Zertifikate: Standard 7 Tage (1 h bis 90 d), keine Erneuerung im Code.
- Ohne Szenario-Paket startet der Client-Daemon nicht (kein Erzeugungswerkzeug im Repository).
- `swarmblock-client enroll` muss als root laufen (`master.pub` root-eigen); danach Rechte des
  Zustandsverzeichnisses für den Daemon-Benutzer sicherstellen (siehe SETUP.md 8.2).
- Der Master hat kein Docker-Image für den Client; der Client ist ein Linux-Systemdienst.
- Es gibt keine Befehle für Passphrasen-Wechsel oder Master-Schlüssel-Rotation.
