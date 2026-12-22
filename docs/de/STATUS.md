[English](../en/STATUS.md) | Deutsch

# swarmblock – Implementierungsstand

Abgleich zwischen dem Konzept ([TECH_STACK.md](TECH_STACK.md)) und dem Code. Stand: Prüfung der Quellen
am 21.12.2026. Alle Pfade sind relativ zu `crates/` (zum Beispiel
`swarmblock-master/src/peer/abuse.rs`). Zeilennummern fehlen absichtlich, weil sie schnell veralten.

Legende: **Implementiert** · **Teilweise** · **Teilweise gebaut** (Code vorhanden, ein Teil fehlt) ·
**Geplant** (nur im Konzept, nicht im Code) · **Offen** (implementiert, aber nicht gegen die echten Ziele getestet).

## 1. Implementiert

| Bereich | Stand | Fundstelle |
|---|---|---|
| Master: `init`, `run`, `token create`, `api-token create`, `user create/reset-totp/disable`, `peer export`, `ca-export`, `scenario sign`, `scenario verify` | Implementiert | `swarmblock-master/src/main.rs`, `scenario_pkg.rs` |
| Master-Konfiguration (TOML + `SWARMBLOCK_*`-Umgebung), Validierung | Implementiert | `swarmblock-master/src/config.rs`, `examples/master.toml` |
| Keystore (verschlüsselte Dateien, Passphrase aus Datei/Umgebung) | Implementiert (nur Dateispeicher) | `swarmblock-master/src/keystore.rs` |
| Persistenz SQLite (WAL), eingebettete Migrationen | Implementiert | `swarmblock-master/src/store/sqlite.rs`, `migrations/sqlite/` |
| Interne CA je Master, Client-/Bouncer-/Server-Zertifikate (Ed25519) | Implementiert | `swarmblock-core/src/pki.rs`, `swarmblock-master/src/init.rs`, `identity.rs` |
| TLS 1.3 mit X25519MLKEM768 für die eigenen Wege von Swarmblock, hybride Kanalbindung, hybride Signaturen (Ed25519 + ML-DSA-65). Externe Wege bevorzugen X25519MLKEM768 und fallen auf klassisch zurück (siehe [ARCHITECTURE.md](ARCHITECTURE.md), 6.1) | Implementiert | `swarmblock-core/src/tls.rs`, `channel_binding.rs`, `crypto.rs` |
| Enrollment mit Einmal-Token, CA-Pinning, Besitznachweis, Freigabe (`pending` → `active`) | Implementiert | `swarmblock-master/src/enroll.rs`, `token.rs`, `swarmblock-core/src/enroll_token.rs`, `swarmblock-client/src/enroll.rs`, `swarmblock-bouncer/src/enroll.rs` |
| Start-Trust pro Client bei der Freigabe (nur Admin, optional, `(0, max_trust]`), per API, `client approve --trust` und Panel | Implementiert | `swarmblock-master/src/admin.rs` (`approve_client_with`), `api/handlers.rs`, `swarmblock-cli/src/cli.rs`, `web/src/pages/Clients.tsx` |
| Zertifikatserneuerung für Client, Bouncer und Bouncer-Agent (vor Ablauf, mit Besitznachweis) sowie für das Server-Zertifikat des Masters | Implementiert | `swarmblock-core/src/renewal.rs` (`request_renewal`), `swarmblock-master/src/service.rs` (`renew`), `identity.rs` (`renew_server_cert_if_due`) |
| gRPC-Datenweg: `PushSignals`, `Subscribe`, `Heartbeat` mit Limits, Replay-Schutz, Vertrauensabzüge | Implementiert | `swarmblock-master/src/service.rs`, `signals.rs`, `sessions.rs` |
| Scoring: Deduplizierung, Verfall, Vertrauen, Quorum `k` mit Hysterese, Backoff-TTL, IPv6-/64-Aggregation, Präfix-Aggregation | Implementiert | `swarmblock-core/src/scoring.rs` |
| Signierte Sperrliste (Snapshot/Delta/Control), Rollback-Schutz, `valid_until` | Implementiert | `swarmblock-core/src/blocklist.rs`, `swarmblock-master/src/service.rs` |
| Signierte Allowlist-Verteilung: die Allowlist des Masters (global und je Zone) ist Teil der signierten Nutzlast | Implementiert | `swarmblock-core/src/blocklist.rs` (`master_allowlist`, `protected_with_allowlist`) |
| Dry Run (Master, Zone, Client/Bouncer, lokal; ODER-verknüpft; fail-safe bis zum ersten Control-Frame; `until`; Alarm bei Ablauf ohne Master) | Implementiert | `swarmblock-core/src/blocklist.rs` (`effective_dry_run`), `swarmblock-master/src/state.rs`, `swarmblock-client/src/enforce/mod.rs` |
| Allowlist/Never-Block (eingebaut, konfigurierbar, über die API). Eine Allowlist-Änderung schneidet bestehende Sperren zu: ganz geschützte Sperren werden zurückgezogen, teilweise geschützte durch die Restteile ersetzt; `admin_wide`-Sperren werden nur geschnitten, nie zurückgezogen (`allowlist_apply.rs`). Präfixgrenzen | Implementiert | `swarmblock-master/src/allowlist.rs`, `allowlist_apply.rs`, `swarmblock-core/src/net.rs`, `swarmblock-client/src/enforce/protect.rs` |
| Nachträgliches Never-Block (ein neuer Never-Block-Eintrag wirkt auf bestehende Sperren): bei Freigabe eines Clients, Bestätigung einer Client-Adresse durch den Operator (`protect-address`), neuem oder geändertem Peer, geänderten per DNS aufgelösten Peer-Adressen und beim Start werden bestehende Sperren geschnitten oder zurückgezogen; `admin_wide`-Sperren bleiben mit Alarm. Eine Adressänderung eines Clients allein passt bestehende Sperren nicht an; sie löst nur einen Alarm aus | Implementiert | `swarmblock-master/src/allowlist_apply.rs`, `state.rs`, `admin.rs`, `service.rs`, `peer/manage.rs`, `peer/federation.rs`, `access/aggregate.rs`, `signals.rs`, `tests/never_block_adjust.rs` |
| Admin-Entsperrung eines gesperrten Zugangs-Identifikators (`POST /api/v1/access/bans/unban`) | Implementiert | `swarmblock-master/src/api/access.rs` (`unban`) |
| Client-Daemon: Quellen file/journald/syslog, Erkennung, Outbox, Reconnect, IPC | Implementiert | `swarmblock-client/src/daemon.rs`, `detect.rs`, `source/`, `ipc.rs` |
| Logquellen Docker, Kubernetes und CRI (Container-Logs) | Implementiert | `swarmblock-client/src/source/docker.rs`, `kubernetes.rs`, `cri.rs`; Konfiguration `[sources.docker]`, `[sources.kubernetes]` |
| Syslog-Empfänger mit TLS und optionalem Client-Zertifikat (`tls_cert_file`, `tls_key_file`, `tls_client_ca_file`, `tls_pq_only`) | Implementiert | `swarmblock-client/src/source/syslog.rs` (`load_tls`), `daemon.rs`, `config.rs` |
| Szenario-Paket: Signieren (`scenario sign`) und Prüfung durch den Client (signiert, Version, Rollback-Prüfung) | Implementiert | `swarmblock-master/src/scenario_pkg.rs` (`sign_scenarios`, `sign_cli`), `swarmblock-client/src/scenario.rs` |
| Client-Enforcer (privilegiert): Selbstprüfung der Signaturen, eigene Never-Block-Menge, Limits, sofortige Sperren, Dry Run | Implementiert | `swarmblock-client/src/enforce/` |
| Backends nftables, iptables+ipset | Implementiert | `swarmblock-client/src/enforcer/nft.rs`, `ipset.rs` |
| Client-Befehl `status`: eine nur lesende Anfrage an den Enforcer, Text oder `--json` (Backend, Dry-Run, Alarme, Sperrliste, Zähler, zusätzlich geschützte Master-Adressen) | Implementiert | `swarmblock-client/src/status.rs`, `src/main.rs`, `tests/status_cli.rs` |
| Backend ufw | Teilweise (experimentell; höchstens 1000 Einträge, `enforcer/ufw.rs` `MAX_ENTRIES`; nicht mit der gehärteten Unit) | `swarmblock-client/src/enforcer/ufw.rs` |
| systemd-Units: Master; Client-Daemon (`swarmblockd`), Enforcer und Docker-Reader; Bouncer. Der Bouncer-Agent hat FreeBSD-rc-Skripte statt einer systemd-Unit | Implementiert | `packaging/systemd/` (Master), `crates/swarmblock-client/packaging/systemd/`, `crates/swarmblock-bouncer/packaging/systemd/`, `crates/swarmblock-bouncer-agent/packaging/freebsd/` |
| Client-Pakete (`.deb` und `.rpm`, x86_64 und aarch64) mit Woodpecker-Pipeline. Noch nicht auf einem echten Server ausgeführt | Implementiert (in der CI noch nicht auf einem echten Server ausgeführt) | `packaging/client/`, `.woodpecker/client-packages.yml` |
| Container-Images (Master, Master mit Panel, nginx-Panel, Bouncer), per Woodpecker-Pipeline in die Forgejo-Registry `git.ar21.de/sebleh/` gepusht (Tags `dev` und `v*`). Noch nicht in der CI ausgeführt | Implementiert (in der CI noch nicht ausgeführt) | `docker/`, `.woodpecker/docker-images.yml`, `packaging/README.de.md` |
| Remote-Bouncer: Prüfung wie beim Client, Ziele Cloudflare, AWS WAF (SigV4), OPNsense, Rollback-Datei, Dry Run | Offen: implementiert, **nicht gegen echte APIs getestet** (Mock-Tests) | `swarmblock-bouncer/src/target/` (`cloudflare.rs`, `aws.rs`, `sigv4.rs`, `opnsense.rs`, `mock.rs`), `engine.rs` |
| Bouncer-Agent: Rechtetrennung (Agent und privilegierter Prozess), Backends für FreeBSD pf und Windows-Firewall, Test-Backend unter Linux | Implementiert; **pf und Windows nur als Befehlsbauer unter Linux getestet** (siehe `crates/swarmblock-bouncer-agent/README.md`) | `swarmblock-bouncer-agent/src/backend/pf.rs`, `backend/windows.rs`, `backend/mock.rs` |
| Pull-Endpunkt (`/v1/snapshot`, `/v1/deltas`, `/v1/blocklist.txt`), Bearer-Tokens, Ratenlimits | Implementiert | `swarmblock-bouncer/src/pull.rs`, `pull_tokens.rs` |
| Admin-REST-API `/api/v1` (Zonen, Policy, Clients, Enrollment-Tokens, Entscheidungen, Allowlists, Statistiken, Audit, API-Tokens, Benutzer, Peers, Dry Run), OpenAPI | Implementiert | `swarmblock-master/src/api/server.rs`, `handlers.rs`, `openapi.rs` |
| Rollen `viewer`/`operator`/`admin` mit Geltungsbereich `master`/`zone:<id>` | Implementiert | `swarmblock-master/src/admin.rs`, `api/auth.rs` |
| Panel-Benutzer: Passwort (Argon2id) + TOTP, Sitzungen (Cookie, CSRF), Anmeldesperren | Implementiert | `swarmblock-master/src/users.rs`, `totp.rs`, `api/session.rs`, `api/guard.rs` |
| Web-Panel (Dashboard, Zonen, Clients, Enrollment, Entscheidungen, Allowlists, Peers, API-Tokens, Benutzer, Audit, Master-Dry-Run), Auslieferung durch den Master (`admin_panel_dir`) | Implementiert | `web/`, `swarmblock-master/src/api/panel.rs` |
| `swarmblockctl` (alle Befehle der Admin-API, gepinnte CA, Token aus Datei/stdin/Umgebung) | Implementiert | `swarmblock-cli/src/cli.rs`, `conn.rs` |
| Peering: Export/Import von Angeboten, Pinning, Peer-Listener (mTLS, PQ), Envelopes mit Sequenz-/Replay-Schutz, Dialer mit Backoff | Implementiert | `swarmblock-master/src/peer/` (`offer.rs`, `service.rs`, `dialer.rs`, `receive.rs`, `registry.rs`) |
| Peer-Missbrauch: Nachrichten mit dem Grund `bad_signature`, `key_mismatch`, `malformed`, `too_large` oder `too_many_entries` werden je Peer gezählt (andere Gründe nicht); über der Grenze wird der Peer getrennt (Sperrzeit) und verliert Vertrauen, mit Audit-Eintrag | Implementiert | `swarmblock-master/src/peer/abuse.rs` (`enforce_abuse`, `is_invalid_reason`, `INVALID_THRESHOLD`, `COOLDOWN_MS`) |
| Föderation: Origin-/Hop-Signaturen, Annahme-/Weiterleitungsrichtlinie, Quorum `k_peer`/`t_peer` mit Unabhängigkeit (`operator_id`), Quelllimits, `apply`/`observe`/`none`, Notstopp, Vertrauensrückmeldung | Implementiert | `swarmblock-master/src/peer/federation.rs`, `quorum.rs`, `policy.rs`, `forward.rs`, `swarmblock-core/src/provenance.rs` |
| Option für das Community-Quorum `community_counts_as_quorum` (Zonen-Policy, `peer`, Standard aus): ein Community-Block zählt in dieser Zone allein als volles Peer-Quorum, wenn der Sender die Rolle `upstream_community` hat, der Origin gleich dem Sender ist (nicht weitergeleitet, keine Provenance-Hops), die Entscheidung nicht `single_source` ist, die Quelle Community und die Aktion Block ist und das `base_weight` des Senders mindestens `t_peer` beträgt. Accept-Policy und Never-Block gelten weiterhin | Implementiert | `swarmblock-core/src/scoring.rs` (`PeerPolicy`), `swarmblock-master/src/peer/federation.rs` (`counts_as_community_quorum`, `adopt_verdict`), `web/src/pages/PolicyEditor.tsx` |
| Manuelle Sperren an Peers: nur, wenn der empfangende Master das Pseudo-Szenario `manual` in seiner Annahmerichtlinie akzeptiert (leere Szenarioliste nimmt nichts an) | Implementiert | `swarmblock-master/src/peer/policy.rs` (`MANUAL_SCENARIO`) |
| Rücknahme von Entscheidungen an Peers: vom Ursprungs-Master signiert (`CTX_DECISION_REVOCATION`); nur der Ursprung darf zurücknehmen | Implementiert | `swarmblock-master/src/peer/revocation.rs` (`forward_revocations`, `handle_peer_revocation`) |
| Widerspruch gegen Community-Entscheidungen: automatischer Widerspruch mit Grenzen je Betreiber, Zurückziehen widersprochener Entscheidungen, Sperrzeit für Zurückziehen und Abzug für Beitragende (`[community]`) | Implementiert | `swarmblock-master/src/peer/hub.rs` (`auto_dispute_once`, `dispute_allowed`), `federation.rs` (`withdraw_peer_decisions`), `config.rs` |
| Peer-Aggregate: von direkt verbundenen Absendern mit Annahmerichtlinie empfangen; bewertet, gespeichert und im Scoring als externe Evidenz genutzt | Implementiert | `swarmblock-master/src/peer/aggregate.rs` (`handle_peer_aggregates`, `external_score`), `federation.rs` |
| Community-Schlüsselverzeichnis: ein Community-Master stellt ein signiertes Verzeichnis seiner Sub-Master aus (`[community] enabled`) und sendet es an sie | Implementiert | `swarmblock-master/src/peer/community.rs`, `directory.rs` |
| Community-Master-Rolle: Konsens der Sub-Master mit eigenem Quorum `k_c`, Canary-Stufe (`Observe` an Peers mit `canary = true`) | Implementiert (nur mit `[community] enabled`) | `swarmblock-master/src/peer/consensus.rs`, `community.rs`; Tests in `swarmblock-master/tests/community.rs` |
| Zugangs-Master und Zugangsportal: Anmeldung und Login per E-Mail-Link oder OIDC, Zugangs-Tokens, Sperren, Cooldown, Liste der Wegwerf-Domains, öffentlicher HTTPS-Listener | Implementiert | `swarmblock-master/src/access/` (`accounts.rs`, `client.rs`, `identity.rs`, `join.rs`, `aggregate.rs`), `access/portal/` (`mail.rs`, `oidc.rs`, `listener.rs`, `http.rs`, `disposable.rs`) |
| OIDC-Login für das Zugangsportal (`issuer_url`, Anbieter-Richtlinie, Zielprüfung, siehe SETUP 11a) | Implementiert (nur Zugangsportal) | `swarmblock-master/src/access/portal/oidc.rs` |
| Sperrliste für entfernte Clients/Bouncer/Peers (Schlüssel-ID, Zertifikatsnummer) im Master | Teilweise (lokal; Widerruf von Zertifikaten und Schlüsseln an Peers ist geplant, siehe Abschnitt 3) | `swarmblock-master/src/admin.rs`, `peer/manage.rs`, `peer/resolver.rs` |
| Metriken (Prometheus), `/healthz`, Audit-Log | Implementiert | `swarmblock-master/src/metrics.rs`, `store` (Audit) |
| Bouncer-Metriken | Implementiert | `swarmblock-bouncer/src/metrics.rs` |
| Container: Dockerfiles, Compose, nginx-Panel; `Makefile`; CI (fmt, clippy, Tests, nft-Tests, Web, cargo-deny); Release-Workflow (Binaries, SBOM, Prüfsummen/Signaturen) | Implementiert | `docker/`, `packaging/`, `Makefile`, `.github/workflows/` |
| Meldung über den Heartbeat: Clients melden ihren Enforcer-Zustand an den Master (auf dem Master nur im Speicher); sichtbar in der API-Client-Liste, `swarmblockctl client show` und der Panel-Seite Clients | Implementiert | `swarmblock-proto/proto/swarmblock/v1/client.proto` (`EnforcerReport`), `swarmblock-client/src/report.rs`, `swarmblock-master/src/enforcer_report.rs`, `daemon.rs`, `enforce/cases.rs` |
| Prüfung des Zustands der E-Mail-Kanonisierung: das Zugangs-Portal startet nicht, wenn der gespeicherte Zustand der Kanonisierungsregeln nicht zur Implementierung oder zu den konfigurierten Regeln passt; der Rest des Masters läuft weiter | Implementiert | `swarmblock-master/src/access/identity.rs` (`check_canonical_email_state`), `access/portal/mod.rs` (`portal_may_start`) |
| Vom Operator bestätigte Client-Adressen: `protect-address` bestätigt die Adresse eines Clients und schützt die Sperren, die sie abdecken; `approve --expect-address` tut dasselbe bei der Freigabe. Eine spätere Adressänderung löst `alarm.client_address_changed` aus (höchstens einer je Client und Stunde) und passt bestehende Sperren nicht an | Implementiert | `swarmblock-master/src/state.rs` (`set_confirmed_address`, `alarm.client_address_changed`), `admin.rs`, `api/handlers.rs` (`protect-address`), `swarmblock-cli/src/commands.rs` (`--expect-address`) |
| Selbstschutz des Masters (eigene Netzwerkadressen und Standard-Gateways werden nie gesperrt) | Implementiert | `swarmblock-master/src/own_addresses.rs`, `state.rs` (`never_block_reason`), `jobs.rs` |
| Bekannte Dienste: Anbieterlisten (CDNs, Suchmaschinen-Crawler, Root-Server) über HTTPS mit Zertifikatsprüfung, Größenlimit (1 MiB), Plausibilitätsprüfungen, Übernahme kleiner Änderungen, Bestätigung der Erstladung und großer Änderungen (mehr als 20 % der Einträge oder des abgedeckten Raums, gegenüber der zuletzt bestätigten Liste), Einträge getrennt von der API-Allowlist, tägliche Aktualisierung, `scope = "community"` speist die Community-Allowlist | Implementiert (Rückwärts-/Vorwärts-DNS-Prüfung der Crawler ist nicht enthalten, siehe Abschnitt 3) | `swarmblock-master/src/known_services.rs`, `allowlist.rs`, `api/handlers.rs`, `swarmblockctl` (`known-service`) |
| Entsperren eines gesperrten Clients: zurück auf „wartend“; die Freigabe mit Adressprüfung ist nötig; Schlüssel und Vertrauen bleiben; die gemerkte Adresse wird vergessen | Implementiert | `swarmblock-master/src/admin.rs` (`unsuspend_client`), `api/handlers.rs`, `swarmblock-cli/src/commands.rs`, `web/src/pages/Clients.tsx` |
| Quelle der Community-Allowlist (Root-Server, große Resolver): eine gepflegte Quelle über HTTPS mit Prüfungen, gespeist über `scope = "community"` der bekannten Dienste | Implementiert | `swarmblock-master/src/known_services.rs`, `peer/hub.rs` (`reload_community_allow`) |

## 2. Teilweise gebaut (Code vorhanden, ein Teil fehlt)

| Punkt | Aktueller Stand im Code |
|---|---|
| **Widerruf von Zertifikaten und Schlüsseln an Peers** | Widerrufe von Entscheidungen werden an Peers gesendet (Abschnitt 1). Eine Nachricht für den Widerruf von Zertifikaten oder Schlüsseln gibt es noch nicht. `CTX_REVOCATION` ist definiert und dafür vorgesehen, aber nicht verwendet. |
| **Alarmierung** (Dry-Run-Wechsel, „Bouncer nicht synchron“) | Metriken und Log-Alarme vorhanden (`swarmblock_dry_run_active`). An Admins wird nichts gesendet. |
| **Backend ufw** | Experimentell, siehe Abschnitt 1. |
| **Bouncer-Ziele und Bouncer-Agent-Backends** | Nur Mock-Tests (`swarmblock-bouncer/src/target/mock.rs`, `tests/e2e.rs`). pf und Windows sind auf echten Systemen nicht getestet. |

## 3. Geplant / im Konzept, nicht im Code

| Konzeptpunkt (TECH_STACK.md) | Stand | Fundstelle / Hinweis |
|---|---|---|
| Widerruf von Zertifikaten und Schlüsseln an Peers | Geplant | siehe Abschnitt 2 |
| Rückwärts-/Vorwärts-DNS-Prüfung der Suchmaschinen-Crawler (`hickory-resolver`, validierender Resolver) | Geplant | nicht Teil der Listen bekannter Dienste, die nur die vom Anbieter veröffentlichten Adressen abdecken |
| OIDC-Login für das Admin-Panel | Geplant | Das Panel nutzt Passwort + TOTP (`users.rs`). OIDC gibt es nur für das Zugangsportal. |
| Großer Modus: PostgreSQL (`sqlx` postgres) | Geplant | nur `store/sqlite.rs`; keine Postgres-Abhängigkeit |
| Großer Modus: NATS JetStream als Bus | Geplant | nur der In-Process-Bus (`swarmblock-master/src/bus.rs`, Trait `DecisionBus`) |
| Großer Modus: Valkey/Redis für Zähler | Geplant | nicht vorhanden |
| PKCS#11/HSM/Secret-Manager für Schlüssel | Geplant | nur `FileKeyStore` |
| Proxy-Plugins für Bouncer | Geplant | nicht vorhanden; nur der Pull-Endpunkt als Schnittstelle |
| ASN-Datenbank (`maxminddb`, ASN-Bonus/Unabhängigkeit) | Geplant | keine Abhängigkeit und keine Anbindung; die Unabhängigkeitsgruppen im Scoring nutzen das Subnetz (und ein ASN-Feld, falls bekannt), aber keine Datenbank |
| Verteilung der Szenarien durch den Master an Clients | Geplant | Signieren existiert (`scenario sign`). Die Verteilung ist manuell: die Datei wird von Hand auf den Client kopiert und über `scenario_package` gelesen. |
| Schlüsselwechsel des Master-Schlüssels (alter Schlüssel signiert neuen) | Geplant | nicht vorhanden |
| Helm-Chart/Kustomize, Grafana-Dashboards | Geplant | nicht vorhanden |
| Bouncer-Ziele gegen echte APIs getestet | Offen | nur Mock-Tests (`swarmblock-bouncer/src/target/mock.rs`, `tests/e2e.rs`) |
| OpenTelemetry-Traces (ADR-0018 hat sie gewählt) | Geplant | noch kein Code (keine `opentelemetry`-Abhängigkeit in `crates/`); Metriken und Audit-Log sind umgesetzt |

## 4. Bekannte Grenzen im Betrieb

- Server-Zertifikat des Masters: 365 Tage; wird erneuert, wenn es fällig ist (`renew_server_cert_if_due`, `identity.rs`).
- Client-/Bouncer-Zertifikate: Standard 7 Tage (1 h bis 90 d); Client-Daemon und Bouncer erneuern sie vor Ablauf (`request_renewal`).
- Ohne Szenario-Paket startet der Client-Daemon nicht. Das Paket wird mit `swarmblock-master scenario sign` erzeugt und von Hand auf den Client kopiert.
- `swarmblock-client enroll` muss als root laufen (`master.pub` gehört root); danach die Rechte des State-Verzeichnisses für den Daemon-Benutzer prüfen (siehe SETUP.md 8.2).
- Der Master hat kein Docker-Image für den Client; der Client ist ein Linux-Systemdienst.
- Es gibt keine Befehle zum Ändern der Passphrase oder zum Rotieren des Master-Schlüssels.
- Die Client-Pakete sind gebaut und geprüft, aber die Woodpecker-Pipeline ist noch nicht auf einem echten Server gelaufen.
