[English](../en/ARCHITECTURE.md) | Deutsch

# swarmblock – Architektur: wie der Go-Code arbeitet

Dieses Dokument beschreibt den Go-Code des Branches `go`, so wie er am 2026-12-22 geschrieben ist. Code-Verweise haben die Form
`Pfad`: Funktion. Was noch nicht geschrieben ist, ist als solches markiert; [STATUS.md](STATUS.md) listet den Stand jedes Teils,
[TECH_STACK.md](TECH_STACK.md) enthält Konzept und Entscheidungen, und die ADRs in [../adr/](../adr/) enthalten die Begründungen.

## 1. Begriffe

| Begriff | Bedeutung |
|---|---|
| Signal | Eine Beobachtung eines Clients: ein Szenario hat gegriffen, mit IP, Zeit und Quelle. Clients senden Signale in Stapeln. |
| Szenario | Eine Regel, die Logzeilen in Signale umwandelt (Muster, Schwellen, Fenster, Schwere). Siehe [scenarios/README.md](../../scenarios/README.md). |
| Zone | Ein Mandant oder Standort eines Masters mit eigener Policy, eigenen Clients, eigener Allowlist und eigenem Versionszähler. |
| Decision | Ein Block- oder Allow-Eintrag einer Zone mit TTL. Der Master erzeugt Decisions aus Signalen (Quorum). |
| Liste | Der signierte Zustand einer Zone bei einer Version: ein Snapshot (ab 0) oder ein Delta (ab Cursor), mit `valid_until`. |
| Steuerframe | Ein signierter Dry-Run-Schalter für eine Zone, einen Client oder den Master. |
| Enforcer | Der privilegierte Prozess eines Clients, der die Firewall schreibt. |
| Bouncer | Ein entfernter Abnehmer der Liste, der in einen externen Dienst schreibt (Cloudflare, AWS WAF, OPNsense) oder ein Agent auf einem anderen Host. |
| Master | Der Prozess, der Signale annimmt, bewertet, Decisions ausstellt und Listen an seine Clients schickt. |

## 2. Prozesse und Binaries

| Prozess | Binary und Befehl | Paket | Läuft als, Rechte |
|---|---|---|---|
| Master | `swarmblock-master init \| run \| scenario \| token \| api-token \| peer` | `cmd/swarmblock-master`, `internal/master` | Eigener Benutzer (`swarmblock-master`), keine Capabilities |
| Client-Daemon | `swarmblock-client daemon` | `cmd/swarmblock-client`, `internal/client` | Benutzer `swarmblock`, keine Firewall-Rechte |
| Client-Enforcer | `swarmblock-client enforcer` | `internal/enforce` | Benutzer `swarmblock-enforcer` nur mit `CAP_NET_ADMIN` |
| Docker-Reader | `swarmblock-client docker-reader` | `internal/client` (`reader.go`) | Benutzer `swarmblock-docker`, Leserecht auf den Docker-Socket |
| Enrollment und Status | `swarmblock-client enroll`, `status` | `internal/client` (`auth.go`, `status.go`) | Von Hand gestartet. Als root führt `enroll` das Enrollment als Dienstbenutzer aus und installiert den Master-Schlüssel (siehe [SETUP.md](SETUP.md)) |
| Remote-Bouncer | `swarmblock-bouncer run \| enroll \| status \| agent-token \| pull-token` | `cmd/swarmblock-bouncer`, `internal/bouncer` | Benutzer `swarmblock-bouncer` |
| Bouncer-Agent | `swarmblock-bouncer agent enroll \| fetch \| apply` | `internal/bouncer/agent` | `fetch` unprivilegiert, `apply` mit den Rechten der Firewall |
| Admin-CLI | `swarmblockctl` | `cmd/swarmblockctl`, `internal/ctl` | Von Hand mit einem API-Token gestartet (`--token-file` oder `--token-stdin`); spricht mit der Admin-API |

Client-Daemon und Enforcer sind getrennte Prozesse, die über einen Unix-Socket sprechen. Der Daemon liest Logs und spricht
mit dem Master; er fasst die Firewall nie an. Der Enforcer nimmt nur typisierte Anfragen an und prüft jeden Eintrag selbst.
Der Docker-Reader ist ein dritter Prozess, damit auch der Daemon nie den Docker-Socket braucht.

### 2.1 Pakete

| Paket | Inhalt |
|---|---|
| `internal/wire` | Alle JSON-Nachrichten zwischen den Komponenten, Pfade, Größenlimits (`MaxListBytes`, `MaxSignalsPerBatch`, ...). |
| `internal/sign` | Hybride Schlüssel (Ed25519 UND ML-DSA-65), der `Signed`-Umschlag, die Signatur-Kontexte. |
| `internal/pki` | Interne CA, Blatt-Zertifikate, TLS-Konfigurationen, der verschlüsselte Schlüsselspeicher (`FileKeyStore`). |
| `internal/fsutil` | Private Verzeichnisse, atomares Schreiben, Lesen von Geheimnisdateien mit Rechteprüfung. |
| `internal/netset` | Präfix-Arithmetik, geschützte Mengen, die eingebaute Never-Block-Menge (`Builtin`). |
| `internal/list` | Empfänger signierter Listen: Signatur, Version, `valid_until`, Rollback-Schutz, gewünschte Blöcke, Steuerframes. |
| `internal/liststore` | Persistenter Zustand des Enforcers: Einträge, Dry-Run-Zustand, Schreibzeiten. |
| `internal/scoring` | Policy, Punktetafel, Vertrauensbuch. |
| `internal/scenario` | Szenarioformat, Prüfung, signierte Szenariopakete. |
| `internal/store` | Schnittstelle `Store` mit SQLite- und PostgreSQL-Implementierung (Master, Abschnitte 9.1 und 9.4). Migrationen in `internal/store/migrations` (SQLite) und `internal/store/migrations_pg` (PostgreSQL). |
| `internal/session` | Identität des Clients und Enrollment mit einem Token, TLS-Client für den Master. |
| `internal/master` | Master-Logik: Signale, Scoring, Decisions, Streams, Enrollment, Heartbeats, Jobs, bekannte Dienste. |
| `internal/master/api` | Admin-API und Panel, aufgebaut aus der Routentabelle in `routes.go`; `run` startet sie, wenn `admin_listen` gesetzt ist (siehe 3). |
| `internal/ctl` | `swarmblockctl`: Befehlstabelle (`commands.go`), HTTP-Client für die Admin-API (`client.go`), Ausgabe. |
| `internal/client` | Quellen, Erkennung, Outbox, Daemon, Status, Enrollment. `internal/client/source` liest die Quellen, `internal/client/detect` prüft Szenarien. |
| `internal/enforce` | Enforcer-Kern (`core.go`), Backends (`nft.go`, `ipset.go`, `ufw.go`), lokale IPC (`ipc`). |
| `internal/bouncer` | Remote-Bouncer: Engine, Ziele (Cloudflare, AWS WAF, OPNsense), Pull-Endpunkt, Metriken. `internal/bouncer/agent` ist der Agent. |
| `internal/peer` | Protokollhilfen der Föderation: Angebote, Richtlinien, signierte Hops, HTTP-Handler für Peers, Missbrauchszähler. Die Master-Seite liegt in `internal/master/federation*.go`. |
| `internal/community` | Konsenskern des Community-Masters: Quorum je Szenario, Median von Bewertung und Lebensdauer, Canary, Einsprüche, Zurückziehen. Er kennt weder Netzwerk noch HTTP. |
| `internal/access` | Access-Master: Konten, Registrierungstoken, Beitritt, Stimmen von Kleinstmastern, Vertrauensbuch. |
| `internal/portal` | Access-Portal: E-Mail-Link, OIDC, Mail, Seiten. Es hat einen eigenen Listener. |
| `internal/e2e` | End-to-End-Tests der Komponenten (nur Testdateien). |

## 3. Listener und Ports

| Prozess | Listener | Standard | Protokoll und Authentisierung |
|---|---|---|---|
| Master | `client_listen` | `0.0.0.0:7443` | HTTP/2 über TLS 1.3 mit X25519MLKEM768, gegenseitiges TLS: nur ML-DSA-65-Client-Zertifikate der eigenen CA (`pki/tls.go`). Pfade `/v1/signals`, `/v1/stream`, `/v1/heartbeat`, `/v1/renew` (`internal/master/handlers.go`). |
| Master | `enroll_listen` | `0.0.0.0:7444` | Nur Server-TLS, kein Client-Zertifikat. Pfad `/v1/enroll`. Der Client wird über sein einmaliges Token authentisiert. |
| Master | `metrics_listen` | `127.0.0.1:9464` | Klartext-HTTP `GET /metrics` (Prometheus-Text, `internal/master/run.go`: `ServeMetrics`). Außerhalb von Loopback nur innerhalb von `admin_networks` und mit `metrics_token_file`. |
| Master | `admin_listen` | aus (kein Standard) | HTTPS mit `admin_cert_file` und `admin_key_file` (TLS-Standardeinstellungen von Go, HTTP/2 oder HTTP/1.1). Klartext-HTTP nur auf einer Loopback-Adresse (`internal/master/api/api.go`). `admin_allowed_networks` und `admin_allowed_sources` filtern die Verbindungen, `admin_trusted_proxies` bestimmt die Proxys, deren `X-Forwarded-For` zählt. Das Panel wird aus `admin_panel_dir` ausgeliefert. Anmeldung per Sitzungscookie mit CSRF-Token oder per API-Token. Die TLS-Einstellung entspricht nicht der der übrigen eigenen Pfade; siehe unten. |
| Client | Enforcer-Socket | `/run/swarmblock/enforcer.sock` | Unix-Socket, Modus 0660, der Benutzer des Gegenübers wird geprüft (`ipc.peer_uid`), höchstens 2 gleichzeitige Verbindungen (`internal/enforce/ipc/ipc.go`). |
| Client | Syslog-Empfänger | aus; `sources.syslog.listen` | Nur TCP, Absender-Allowlist, optional TLS 1.3 mit Client-Zertifikat (`tls_pq_only` für nur Post-Quanten-Schlüsselaustausch), höchstens 64 gleichzeitige Verbindungen (im Code fest; `client.toml` setzt sie nicht). |
| Client | Docker-Reader-Socket | über `reader_socket` (kein Standardwert) | Unix-Socket zwischen Daemon und Reader, Modus 0660; der Daemon prüft den Benutzer des Gegenübers (`ReaderUser`). |
| Bouncer | `pull.listen` | aus | TLS mit eigenem Zertifikat; Endpunkte `/v1/blocklist.txt`, `/v1/snapshot`, `/v1/deltas`; Tokens aus der Pull-Token-Datei. |
| Bouncer | `agent_pull.listen` | aus | Gegenseitiges TLS mit Agent-Zertifikaten; `/v1/snapshot`, `/v1/deltas`, `/v1/renew`. |
| Bouncer | `agent_pull.enroll_listen` | aus | TLS ohne Client-Zertifikat, nur Enrollment (`/v1/enroll`). |
| Bouncer | `metrics.listen` | aus | Klartext-HTTP. Die Konfigurationsprüfung lässt als Host nur `127.0.0.1`, `::1` oder `localhost` zu (`internal/bouncer/config.go`); der Listener prüft es nicht noch einmal. |

Die Listener des Masters für Clients, Enrollment, Peers und die Agent-Endpunkte des Bouncers nutzen TLS 1.3 mit der einzigen
Schlüsselaustausch-Gruppe X25519MLKEM768 (`internal/pki/tls.go`). Der Pull-Endpunkt des Bouncers nutzt dieselbe Gruppe, aber
Token-Authentisierung statt eines Client-Zertifikats (`PullServerConfig`, die dokumentierte Ausnahme in TECH_STACK 5.11).
Auf diesen Listenern gibt es keine Option für einen klassischen Fallback.

**Admin-API:** Sie nutzt `pki` nicht, weil Browser ein gewöhnliches Zertifikat brauchen (`loadTLS` in
`internal/master/api/api.go`). Sie nimmt nur TLS 1.3 an und bevorzugt X25519MLKEM768 (ADR-0028). Verbindungen mit
klassischem Schlüsselaustausch zählt der Server (`swarmblock_external_classical_tls_total`, Label `admin`), die erste
protokolliert er. `swarmblockctl` besteht auf X25519MLKEM768.

## 4. Datenfluss: von einer Logzeile zu einem Firewall-Eintrag

```
Logdatei / journald / Docker-Reader / Syslog
   -> Client-Quelle (internal/client/source)
   -> Erkennung mit den Szenarien (internal/client/detect, scenarios.pkg)
   -> Outbox in state.db (internal/client/store.go)
   -> Stapel alle batch_interval_secs (1..5 s) oder batch_max (1..500)
   -> POST /v1/signals am Client-Listener (internal/master/signals.go: handleSignals)
        Prüfung: observed_at-Fenster, Dedup, Ratenlimits, Prüfung eigener Clients
        Scoring: internal/scoring (Schwelle je k-Stufe, Zerfall, Vertrauen, Deckel je Client)
   -> Decision (internal/master/decisions.go: issueDecisions), Schutzprüfung (protect.go)
   -> Zonenversion + 1, Decisions in master.db gespeichert
   -> Streams der Zone benachrichtigen (internal/master/bus.go)
   -> GET /v1/stream?from=<cursor>: Snapshot- oder Delta-Zeilen signierter SyncMessages (stream.go)
   -> Client-Daemon: Prüfung mit master.pub, Rollback-Prüfung, valid_until (internal/list)
   -> IPC zum Enforcer (internal/enforce/ipc)
   -> Enforcer-Kern: Dry-Run, geschützte Menge, Grenzen, TTL (internal/enforce/core.go)
   -> Backend: nftables (Standard), iptables + ipset oder ufw (experimentell)
```

Lokale Sofortsperren nehmen einen kürzeren Weg. Bei einem eindeutigen lokalen Angriff bittet der Daemon den Enforcer
um eine Sperre einer Adresse mit kurzer TTL (Grenzen in `immediate`: TTL, Rate, Anzahl aktiver Sperren) und meldet das
Signal parallel an den Master. Eine lokale Sofortsperre geht nie an andere Clients.

Bouncer nehmen dieselbe Liste. Ein Remote-Bouncer (`internal/bouncer/engine.go`) prüft die Liste, wendet die Einträge über
sein Ziel an und gibt die Liste an Pull-Abnehmer und Bouncer-Agenten weiter. Der Agent (`internal/bouncer/agent`) holt den
signierten Snapshot und die Deltas in einem Prozess und wendet sie in einem anderen an, der die Firewall-Rechte hat
(`apply_state_dir` enthält den Rollback-Stand und die angewendeten Einträge).

## 5. Schlüssel, Zertifikate und Signaturen

### 5.1 Master

| Datei (in `data_dir/keys/`) | Inhalt | Schutz |
|---|---|---|
| `ca.key` | Seed und Zertifikat (DER) der CA, ML-DSA-65 | AES-256-GCM, Schlüssel aus Argon2id (64 MiB, 3 Durchläufe, 1 Lane) der Passphrase |
| `signing.key` | Seed des hybriden Master-Signaturschlüssels (Ed25519 + ML-DSA-65) | ebenso |
| `admin-totp.key` | Schlüssel, der die TOTP-Geheimnisse der Panel-Benutzer versiegelt (`totpKeyName`, wird genutzt, sobald die Admin-API läuft) | ebenso |

`swarmblock-master init` schreibt diese Dateien und `master.db`, einmalig. Ein zweites `init` wird abgelehnt ("master already
initialised", `internal/master/run.go`: `Init`). Die Passphrase wird aus `passphrase_file` gelesen (oder aus dem systemd-
Credential) und nie aus einem Befehlszeilenargument (`internal/master/config.go`: `Passphrase`). Die Datei darf nicht für
Gruppe oder andere lesbar sein.

Das Serverzertifikat der Listener wird beim Start im Speicher aus der CA ausgestellt (`IssueServerCert`) und von einem Job
erneuert; seine Gültigkeit beträgt 365 Tage. Die CA ist 3650 Tage gültig. Client- und Bouncer-Zertifikate gelten für
`cert_validity` (Standard 7 Tage). Ein entfernter oder gesperrter Client verliert sein Zertifikat daher bei der nächsten
Erneuerung, und zusätzlich verliert er den Stream sofort: Jedes Aufwachen eines Streams prüft den Client erneut (`stream.go`).

### 5.2 Client und Bouncer

| Datei | Ort | Inhalt |
|---|---|---|
| `keys/identity.key`, `keys/identity.crt` | `state_dir` | ML-DSA-65-Schlüssel des Teilnehmers (auf dem Host erzeugt, nie gesendet) und sein Zertifikat, das der Master beim Enrollment ausstellt (`internal/session`). |
| `master.pub` | `master_key_file`, Standard `/etc/swarmblock/master.pub` | Öffentlicher Schlüssel des Masters, beim Enrollment geschrieben. Gehört root (der Enforcer lehnt es sonst ab). |
| `state.db` | `state_dir` | Outbox, Quell-Positionen, gepinnte Werte (Szenarioversion), lokale Sperren. |
| `scenarios.pkg` | `state_dir` | Das zuletzt empfangene signierte Szenariopaket des Masters. Ein konfiguriertes `scenario_package` hat Vorrang. |
| `agent.key`, `agent.crt` | Zustandsverzeichnis des Bouncer-Agenten | Identität des Agenten, mit der CA des Bouncers eingeschrieben (`internal/bouncer/agent/fetch.go`). |

Enrollment (`internal/session/session.go`: `Enroll`): Der Client erzeugt sein Schlüsselpaar, sendet die CSR mit dem Token an den
Enrollment-Listener, prüft den CA-Fingerabdruck und die Master-Schlüssel-ID aus dem Token und speichert Zertifikat und
Master-Schlüssel. Tokens sind einmalig, kurzlebig (höchstens 7 Tage) und an eine Zone und eine Art (Client oder Bouncer)
gebunden. Sie werden nur als Hash gespeichert.

### 5.3 Was signiert wird, und warum

Signiert werden nur Daten, die eine Verbindung überdauern oder weitergereicht werden. Alle anderen Nachrichten schützt die
gegenseitige TLS-Sitzung (ADR-0028). Signierte Daten haben einen `wire.Signed`-Umschlag:

```json
{"key_id": "...", "payload": "<Base64 der rohen JSON-Bytes>", "ed25519": "...", "mldsa65": "..."}
```

Die Signatur deckt das Signatur-Kontextlabel, ein Nullbyte und die Payload-Bytes ab. Es gibt keine kanonische JSON-Form: Die
Bytes, die signiert wurden, sind die Bytes, die geprüft werden (`internal/sign/sign.go`: `Sign`, `Verify`, `edMessage`).
Beide Teile müssen prüfen. Jeder Nachrichtentyp hat ein eigenes Kontextlabel:

| Kontext | Signierte Daten | Geprüft von |
|---|---|---|
| `swarmblock-list-v1` | Snapshots und Deltas einer Zone | Client-Daemon, Remote-Bouncer, Bouncer-Agent |
| `swarmblock-control-v1` | Dry-Run-Schalter | Client, Remote-Bouncer |
| `swarmblock-scenarios-v1` | Szenariopakete | Client-Daemon |
| `swarmblock-decision-v1`, `-hop-v1`, `-revocation-v1` | Decisions mit Herkunft, Hops, Widerrufe zwischen Mastern | Peers |
| `swarmblock-dispute-v1` | Einsprüche eines Sub-Masters gegen eine Community-Entscheidung | Community-Master |
| `swarmblock-join-v1` | Beitrittsnachweis eines Kleinstmasters | Access-Master |
| `swarmblock-peer-offer-v1` | Peer-Angebote | Peers |
| `swarmblock-directory-v1` | Schlüsselverzeichnis: definiert, nicht verwendet; empfangene Verzeichnis-Nachrichten werden ignoriert | noch keiner |

Signale sind nicht signiert. Die Verbindung des Clients authentisiert ihn; der Master zählt und bewertet die Signale.

## 6. Zonen, Versionen und Streams

- Eine Zone hat eine Policy (`scoring.Policy`, als JSON in der Tabelle `zones` gespeichert), einen Dry-Run-Schalter für die
  Zone und ihre Clients. Ein Client ist nach dem Enrollment `pending`, nach der Freigabe `active`, und ein Operator setzt ihn
  auf `suspended` oder entfernt ihn.
- Jede Änderung einer Zone gibt ihr eine neue Version, einen monotonen Zähler (`version`). Eine Liste trägt `from`, `version`,
  `valid_until_ms` und `master_time_ms` (`internal/wire/wire.go`: `List`).
- `GET /v1/stream?from=N` antwortet mit zeilenweisen `SyncMessage`-Einträgen und endet nie. Ab 0 beginnt er mit einem
  Snapshot; ab einem Cursor sendet er die Deltas nach diesem Cursor. Danach sendet er jede Änderung der Zone. Ein Stream, der
  eine Zeile nicht innerhalb von 30 s annimmt, endet, und der Client verbindet sich mit seinem Cursor neu (`stream.go`:
  `writeDeadline`).
- Jeder Client darf höchstens `max_streams_per_client` Streams halten (Standard 2); der Master höchstens `max_streams_total`
  (Standard 20.000).
- Listen haben eine Gültigkeit (`list_validity`, Standard 1 h). Der Master erneuert jede Zone nach der Hälfte davon
  (`internal/master/jobs.go`: `listRefresh`), so hat ein gesunder Client immer eine noch gültige Liste.
- Ein Client übernimmt eine Liste nur, wenn die Signatur stimmt, die Zone seine eigene ist, die Version nicht älter ist als die
  gespeicherte (Rollback-Schutz) und `valid_until` in der Zukunft liegt (`internal/list/list.go`).
- Snapshots werden je Zone zwischengespeichert, solange ihr `valid_until` in der Zukunft liegt (`snapshotCache`).

### 6.1 Peer-Quorum (Föderation)

Eine Entscheidung, die ein Peer-Master schickt, wird nur dann eine Sperre einer Zone, wenn Stimmen den Peer-Quorum
erreichen. Die Regeln folgen der Referenz (`quorum.rs`, ADR-0012). Sie sind in `internal/master/federation*.go` und
`internal/store/peers.go` umgesetzt.

- **Stimme.** Die Entscheidung eines Ursprungs für ein Ziel (normiertes Präfix) in einer Zone. Ihr Wähler ist der Betreiber
  des Ursprungs oder der Ursprungs-Master, wenn er keinen Betreiber hat. Ein Wähler hat höchstens eine Stimme je Ziel. Eine
  neuere Stimme desselben Wählers ersetzt die ältere, es sei denn, die ältere ist gültig, hat mehr Gewicht und kommt von
  einem anderen Absender. So kann ein Relay eine direkte Stimme nicht schwächen.
- **Zeit.** Eine Stimme zählt, solange ihre Entscheidung nicht abgelaufen ist und sie innerhalb von `window_secs` der Zone
  gesehen wurde.
- **Widerruf.** Der Widerruf des Ursprungs entfernt genau die Stimme seiner Entscheidung. Eine neuere Stimme desselben
  Wählers bleibt.
- **Unabhängigkeit.** Stimmen, die eine Identität teilen (Betreiber oder Master des Ursprungs oder des Master, der sie
  zugestellt hat), zählen als eine Stimme mit dem höchsten Gewicht ihrer Gruppe. Eine weitergeleitete Kopie und die eigene
  Stimme des Ursprungs über denselben Master sind also eine Stimme.
- **Quorum.** Mindestens `k_peer` Stimmen, die keine Einzelquelle sind, und eine Gewichtssumme von mindestens `t_peer`. Eine
  Einzelquelle addiert ihr Gewicht (höchstens `single_source_weight`), zählt aber nie als Wähler. Eine manuelle Sperre hat
  keine Szenarien und ist daher immer eine Einzelquelle.
- **Übernahme.** Die stärkste Stimme, die keine Einzelquelle ist (höchstes Gewicht, dann die neueste), wird mit der
  Kette übernommen, die ihr Ursprung signiert hat, so wie sie empfangen wurde. Sie behält das Ablaufdatum, das ihr
  Ursprung signiert hat. Danach sind alle Stimmen des Ziels verbraucht.
- **Überlappung.** Stimmen gelten für das exakte Ziel: ein /24 und eine Adresse darin sind zwei Quoren. Eine eigene Sperre,
  die das Ziel umfasst, macht eine Peer-Entscheidung überflüssig: Sie ist weder Stimme noch Bestätigung. Eine überlappende
  Freigabe lehnt sie ab.
- **Widerrufene Übernahme.** Eine widerrufene übernommene Entscheidung wird zurückgezogen, ihre ID bleibt als Grabstein
  erhalten, sodass eine späte Kopie abgelehnt wird. Der Widerruf übernimmt nichts. Später eintreffende Stimmen für das
  Ziel (mit eigenen IDs) beginnen ein neues Quorum.
- **Grenzen.** Je Zone darf ein Absender und ein Wähler höchstens 1000 Stimmen halten (im Code festgelegt). Bei
  `max_entries` insgesamt wird die älteste Stimme des Absenders mit den meisten Stimmen verdrängt, damit ein flutender
  Peer die Stimmen anderer nicht verdrängen kann.
- **Vertrauen.** Die Entfernung einer Peer-Entscheidung durch einen Administrator kostet dem zustellenden Master und dem
  Ursprung Vertrauen. Eine eigene Entscheidung, die eine Peer-Entscheidung überlappt, bestätigt sie einmal und bringt
  dafür Vertrauen. Entscheidungen von Peers bestätigen nie, und ein
  Peer gewinnt nichts, wenn er eine Sperre wiederholt, die wir schon haben (ADR-0022). Eine Sperre gegen die Adresse eines aktiven Clients kostet
  dem Absender Vertrauen.
- **Grabsteine.** Sie gelten je Entscheidungs-ID und Ursprung. Ein Ursprung und ein Absender halten höchstens je 1000
  Grabsteine für Entscheidungen, die dieser Master nie übernommen hat; weitere werden mit `sender_limit` abgelehnt.
  Ein Widerruf einer unbekannten Entscheidung, der älter ist als die längste Peer-Laufzeit plus Uhrenabweichung, wird mit
  `expired` abgelehnt. Er speichert keinen Grabstein und kostet kein Vertrauen.
- **Zerschnittene Sperren.** Zerschneidet ein Schutz eine übernommene Sperre, behalten die Teile die Kette und die ID des
  Originals. Der Widerruf des Ursprungs, das Entfernen des Peers und ein Vollabgleich erreichen sie.
- **Adressen der Peers.** Eine feste Adresse im Endpunkt ist sofort geschützt. Bei einem Hostnamen zählt die erste
  bestätigte Auflösung nur innerhalb einer Stunde nach dem Setzen des Endpunkts durch einen Administrator oder nach dem
  erneuten Setzen. Sie wird gespeichert und passt bestehende Sperren an. Danach schützen Adressen nur vor neuen Sperren
  und lösen `peer_address_changed` aus, je Peer und Stunde einmal. Mehr als 16 Adressen werden ignoriert
  (`peer_addresses_too_many`).
- **Abrufe.** Je Peer läuft höchstens ein Abruf: ein zweites GET oder HEAD bekommt 429. Ab 20 Abrufen pro Sekunde werden
  sie verzögert. POST ist nicht begrenzt.
- **Aufräumen.** Jede Minute löscht der Master Stimmen abgelaufener Entscheidungen und Bestätigungen von Entscheidungen,
  die entfernt oder abgelaufen sind.

## 7. Schutzregeln

Manche Adressen dürfen nie gesperrt werden. Jede Master-Decision und jeder Enforcer-Eintrag wird gegen dieselben Regeln
geprüft: im Master, bevor die Decision gespeichert wird, und im Enforcer, bevor der Eintrag geschrieben wird.

| Grund (`internal/master/protect.go`) | Was geschützt wird | Herkunft |
|---|---|---|
| `builtin` | Loopback, privat, Link-Local, CGNAT, Multicast und ähnliche Bereiche | `netset.Builtin()` (`internal/netset/netset.go`) |
| `allowlist` | globale und zonale Allowlists | Tabelle `allowlist`, Admin-API (noch nicht gestartet) und die Einstellung `allowlist` des Clients |
| `admin_network` | die Admin-Netze des Masters | `admin_networks` in `master.toml` |
| `peer` | Peer-Master | Föderation (`internal/master/federation*.go`) |
| `own_address` | Adressen des Masters selbst | `internal/master/own.go`, alle 10 Minuten gelesen |
| `known_service` | übernommene Listen von Anbietern und Crawlern (Umfang `global` oder `community`) | `known_services` in `master.toml`, `internal/master/known.go` |
| `client_address` | Adressen, die zuletzt von aktiven Clients der Zone kamen | `internal/master/protect.go`: `shields` (nur bei Neuanlage) |

Der Enforcer ergänzt seine eigene Never-Block-Menge: `master_endpoints` (die Master, damit ein Client nie seinen eigenen Master
sperrt), die eigenen Interface-Adressen, die Routing-Tabelle und `/etc/resolv.conf` sowie die Allowlist des Clients. Eine
Sperre, die eine geschützte Adresse überlappt, wird zurechtgeschnitten: Der Enforcer sperrt alle Teilpräfixe außer den
geschützten Adressen (Entscheidung 47 in [TECH_STACK.md](TECH_STACK.md)).

Der Daemon meldet die Adressen der Master als zusätzlich geschützte Adressen (`KindExtraProtected`). Der Enforcer nimmt höchstens 8
an (`maxExtra`), ändert sie höchstens einmal pro Minute (`extraInterval`) und lehnt eine Adresse ab, die in einer Sperre der
aktuellen oder letzten gültigen Liste oder in einer lokalen Sperre liegt, sofern sie nicht als `master_endpoints` konfiguriert
ist (`internal/enforce/core.go`: `setExtra`).

Breite Sperren sind begrenzt. `max_wide_blocks` (Master, Standard 100) und `max_wide_blocks` (Enforcer, Standard 16) begrenzen
die Zahl der Einträge mit einem Präfix kürzer als /24 (IPv4) bzw. /64 (IPv6). Manuelle Sperren durch `admin` dürfen nur
mit einer TTL bis höchstens `max_admin_wide_ttl` (Standard 7 Tage) und einem Audit-Eintrag breiter sein.

## 8. Regeln bei Neustart und Ausfall

Diese Regeln folgen [ADR-0025](../adr/0025-keep-blocks-until-their-own-expiry-without-the-master.md). Aufgehobene Sperren sind
die eine angenommene Ausnahme: Eine Sperre, die der Master während eines Ausfalls aufgehoben hat, bleibt bis eine neue gültige
Liste eintrifft.

| Ereignis | Was passiert |
|---|---|
| Master stoppt | Clients behalten ihre letzte gültige Liste. Sperren gelten bis zu ihrem eigenen `expires_at`. Der Client protokolliert einmal `ALARM` und meldet `list_state = Expired` und `fallback_active`. |
| Master kommt zurück | Clients verbinden sich mit ihrem Cursor neu. Eine neue gültige Liste ersetzt die alte; Sperren, die inzwischen aufgehoben wurden, verschwinden. |
| Client-Daemon startet neu | Outbox und Quell-Positionen stammen aus `state.db`; noch nicht gesendete Signale werden gesendet. |
| Enforcer startet neu | Stellt seine Einträge aus `blocklist-state.json` im `state_dir` wieder her und setzt sie ohne Steuerframe, außer der Master war beim Speichern im Dry-Run. Einträge gelten bis zu ihrem eigenen Ablauf. Solange die Uhr hinter dem letzten Schreibzeitpunkt liegt (kein NTP nach dem Booten), wird nichts entfernt. |
| Enforcer stoppt | Bestehende Firewall-Einträge bleiben bis zum Ablauf ihrer TTL (`internal/enforce/run.go`). |
| Master startet neu | Zonen, Clients, Decisions und die Szenarioversion werden aus `master.db` (SQLite) bzw. der Datenbank (PostgreSQL) geladen (`loadState`). Das Serverzertifikat wird neu ausgestellt. |
| Remote-Bouncer startet neu | Die Liste liegt nur im Speicher. Er liefert keine Liste, bis er den Master wieder erreicht. `run --reset-rollback-state` löscht `state.json` bewusst. |
| Bouncer-Agent startet neu | `apply` stellt seine angewendeten Einträge aus `apply_state_dir` nach denselben Regeln wie der Enforcer wieder her. |
| Szenariopaket ist älter als das gespeicherte | Abgelehnt (Rollback-Schutz, `internal/client/daemon.go`: `verifyPackage`). |

## 9. Speicher

### 9.1 Master (`data_dir/master.db`, SQLite im WAL-Modus, `modernc.org/sqlite`)

Migrationen in `internal/store/migrations`: `0001_init.sql` (zones, clients, enrollment_tokens, revocations, decisions,
decision_log, strikes, seen_batches, audit_events, master_state, api_tokens, users, sessions, allowlists) und `0002_outbox.sql`.
Angewendete Migrationen ändern sich nie (ADR-0020). `store.Store` ist die Schnittstelle; PostgreSQL ist die zweite
Implementierung (Abschnitt 9.4). Die Migrationen 0003 (Peers), 0004 (Access-Master), 0005 (Community-Entscheidungen), 0006 (Community-Einträge in der Outbox,
mit den unten genannten Outbox-Arten) und 0007 (Mitgliedschaft eines Kleinstmasters bei einem Access-Master) sind im Baum; zum Stand des Codes, der sie nutzt, siehe [STATUS.md](STATUS.md).

Audit-Ereignisse werden `audit_retention` lang aufbewahrt (Standard 365 Tage). Strikes werden 30 Tage, Outbox-Zeilen 7 Tage
gehalten; beides wird stündlich gelöscht (`jobs.go`: `pruneJob`). Eine entfernte Entscheidung wird samt ihrer Peer-Kette
gelöscht, wenn sie mindestens 7 Tage zuvor entfernt wurde und abgelaufen ist (`decisionRetention`) und das Änderungsprotokoll
sie nicht mehr nennt. Das Änderungsprotokoll behält die neuesten `log_keep` Versionen je Zone; das begrenzt, wie schnell eine
entfernte Entscheidung gelöscht wird. Aktive Entscheidungen werden nie gelöscht.

Die Outbox des Masters (Tabelle `outbox`) kennt vier Arten. `upsert` und `remove` melden eine geteilte Entscheidung einer Zone
an ihre Peers. `dispute` stellt einen Einspruch an einen vorgeordneten Community-Master in die Warteschlange. `community` trägt
eine Version oder einen Widerruf einer Community-Entscheidung, an einen Sub-Master (gezielter Eintrag) oder an alle nachgeordneten
Sub-Master. Ein Eintrag einer Community-Entscheidung wird in derselben Transaktion geschrieben wie die Änderung, die er meldet;
die Bestätigung eines Peers hält seine Zustellung fest (ADR-0023).

### 9.2 Client (`state_dir/state.db`, SQLite im WAL-Modus)

Tabellen `offsets` (Position je Logdatei oder Journal-Cursor), `outbox` (Signale, die auf den Master warten), `pinned`
(Szenarioversion und ähnliche Werte) und `local_blocks` (Sofortsperren mit ihrer TTL) (`internal/client/store.go`).

### 9.3 Enforcer, Bouncer, Agenten (JSON-Dateien)

| Datei | Prozess | Inhalt |
|---|---|---|
| `blocklist-state.json` (`enforce.StateFile`) | Enforcer | Einträge mit Ablauf, Dry-Run-Zustand mit dem Zeitpunkt des Schreibens |
| `state.json` | Remote-Bouncer | Rollback-Stand und Einträge |
| `pull-tokens.json`, `agents.json` | Remote-Bouncer | Hashes der Pull-Tokens und Agent-Identitäten |
| `state.json`, `agent.json` | Bouncer-Agent | angewendete Einträge und Rollback-Stand; Identität (ID und Zone, ohne Geheimnis) |

Dateien werden atomar geschrieben (`internal/fsutil`: `WriteAtomic`) mit dem Modus ihres Zwecks; Geheimnisse liegen mit
0600 in 0700-Verzeichnissen.

### 9.4 PostgreSQL, Leader, Standby und Epoche (`internal/store/postgres.go`, `internal/store/leader.go`)

Gebaut als Schritt 1 des Large-Modus (ADR-0031). Die Einstellungen stehen im Abschnitt `[postgres]` (`dsn_file`, `ca_file`, `internal/master/config.go`), die Einrichtung in SETUP, Abschnitt 13. Ohne `[postgres]` bleibt es bei SQLite.

- Treiber `github.com/jackc/pgx/v5`, Migrationen in `internal/store/migrations_pg`. Schreibende Transaktionen laufen unter einer gemeinsamen Advisory-Sperre; sie sind damit über alle Instanzen einer Datenbank seriell.
- Leader: `leader.go` hält eine Sitzungs-Advisory-Sperre auf einer eigenen Verbindung. Nur der Leader führt Scoring, Jobs, Peer-Verbindungen und Admin-API aus.
- Standby: Die andere Instanz wartet ohne Listener, ohne Jobs und ohne Migration und versucht es alle 2 Sekunden. Sie übernimmt die Sperre, sobald der Leader ausfällt (`runStore` in `internal/master/storage.go`).
- Epoche: Jede Übernahme erhöht die Epoche in der Tabelle `leader`. Jede schreibende Transaktion prüft sie nach der Schreibsperre (`checkEpoch`). Eine abgeschnittene Leader-Instanz kann danach nichts mehr schreiben; sie beendet sich, sobald sie die Sperre verliert.
- Schlüssel (`internal/master/keystore.go`): CA- und Signaturschlüssel sind Dateien, die der Betreiber einmal auf jede Instanz kopiert. Später erzeugte Schlüssel (TOTP, Access-Root, Community-Link) liegen in der Datenbank, mit der Passphrase verschlüsselt, und ein Übernehmer findet sie dort.
- Die Datenbank ist an den Signaturschlüssel gebunden (`checkKeyBinding` in `storage.go`); eine fremde Datenbank wird abgelehnt.
- Nicht gebaut: Helfer für Client-Verbindungen, Replikate, Partitionen, NATS und Valkey (siehe [TECH_STACK.md](TECH_STACK.md), Abschnitte 4.2 und 4.3).

## 10. Jobs und Perioden

### 10.1 Master (`internal/master/jobs.go`)

| Job | Periode | Zweck |
|---|---|---|
| `expire` | 30 s | Entfernt Decisions, deren Ablauf erreicht ist, und benachrichtigt die Streams jeder Zone einmal. |
| `list_refresh` | Hälfte von `list_validity` | Neue Version jeder Zone, damit die Listen gültig bleiben. |
| `trust_flush` | 1 min | Vertrauenswerte in die Datenbank zurückschreiben. |
| `retry` | 1 min | Fehlgeschlagene Anpassungen wiederholen. |
| `own_addresses` | 10 min | Eigene Adressen des Masters neu lesen. |
| `known_services` | 24 h | Die konfigurierten Listen von Anbietern und Crawlern holen (nur HTTPS). |
| `prune` | 1 h | Strikes, Outbox, entfernte Entscheidungen und alte Audit-Zeilen entfernen. |
| `server_cert` | 1 h | Serverzertifikat erneuern, bevor es abläuft. |

### 10.2 Client

| Schleife | Periode | Ort |
|---|---|---|
| Stapel von Signalen | 1 bis 5 s (`batch_interval_secs`) | `internal/client/loops.go` |
| Heartbeat mit Enforcer-Bericht | 30 s (`master.heartbeat_interval_secs`) | `loops.go` |
| Aktualisierung geschützter Adressen | 10 min; bei Fehler nach 10 s erneut | `internal/client/daemon.go` |
| Überwachung der Szenariodatei | alle 2 s und bei SIGHUP | `internal/client/daemon.go`: `reloadLoop` |
| Enforcer-Takt | 5 s (`tick_secs`); Aktualisierung der geschützten Menge 60 s (`protect_refresh_secs`) | `internal/enforce/run.go`: `tick` |
| Dry-Run-Alarm | 300 s (`dry_run_alarm_interval_secs`) | `internal/enforce/core.go` |

## 11. Bekannte Grenzen

- Ohne `admin_listen` hat der Master keine Admin-API; Zonen, Benutzer, Policies und Client-Freigaben lassen sich dann nicht mit
  `swarmblockctl` anlegen. Siehe
  [SETUP.md](SETUP.md) und [STATUS.md](STATUS.md).
- Die Admin-API nimmt von Browsern auch klassischen Schlüsselaustausch an (Abschnitt 3, ADR-0028).
- Die Verbindungsauthentisierung ruht allein auf ML-DSA-65, weil die Kanalbindung der Rust-Version entfallen ist. Signale sind
  daher gegenüber Dritten nicht beweisbar (ADR-0028).
- Reines Go-SQLite und das Abfragen von Dateien sind langsamer als die C- und inotify-Varianten. Nicht gemessen.
- Go-Builds mit `CGO_ENABLED=0` haben in den Produktionsbuilds keinen Race-Detektor; Races werden mit `go test -race` im
  Test-Container geprüft (siehe Makefile).
