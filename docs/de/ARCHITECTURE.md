[English](../en/ARCHITECTURE.md) | Deutsch

# swarmblock – Architektur: wie es funktioniert

Dieses Dokument beschreibt den **implementierten** Stand. Was nur im Konzept
([TECH_STACK.md](TECH_STACK.md)) steht, ist in [STATUS.md](STATUS.md) aufgeführt. Die Diagramme
sind als Mermaid (rendert auf GitHub/GitLab) und als ASCII-Fallback angegeben.

Inhalt:

1. [Begriffe](#1-begriffe)
2. [Komponenten und Datenflüsse](#2-komponenten-und-datenflüsse)
3. [Enrollment](#3-enrollment)
4. [Erkennung bis Durchsetzung](#4-erkennung-signal-quorum-decision-verteilung-enforcer)
5. [Föderation (Peers)](#5-föderation-peers)
6. [Vertrauens- und Sicherheitsmodell](#6-vertrauens--und-sicherheitsmodell)
7. [Zugangs-Master und Zugangsportal](#7-zugangs-master-und-zugangsportal)

---

## 1. Begriffe

| Begriff | Bedeutung |
|---|---|
| Zone | Logische Gruppe von Clients/Bouncern eines Masters mit eigener Policy, eigenem Quorum und eigener Allowlist. `swarmblock-master init` legt die Zone `default` an. |
| Signal | Vom Client signierte Meldung „IP X hat Szenario S ausgelöst“ (aus Logzeilen erzeugt). |
| Decision | Vom Master erzeugte, signierte Entscheidung (block/allow) über ein IP-Präfix mit TTL, Score und Herkunft (`local`, `peer`, `manual`). |
| Blocklist | Vom Master signierter Snapshot plus Deltas der aktiven Decisions einer Zone. |
| Control-Frame | Vom Master signierte Steuerinformation (Dry-Run-Zustand von Master, Zone und Ziel). |
| Enforcer | Privilegierter Prozess des Clients; setzt die Sperrliste in der Firewall durch. |
| Daemon | Unprivilegierter Prozess des Clients: Logquellen, Erkennung, Verbindung zum Master. |
| Bouncer | Remote-Bouncer: überträgt die Blockliste in externe Systeme (Cloudflare, AWS WAF, OPNsense). |
| Peer | Anderer Master mit bilateralem Vertrauen (gegenseitiges Pinning von CA und hybridem Schlüssel). |

---

## 2. Komponenten und Datenflüsse

### 2.1 Übersicht (Mermaid)

```mermaid
flowchart LR
    subgraph Host["Linux-Host (Client)"]
        LOG["Logquellen<br/>(Dateien, journald, Syslog-TCP)"]
        DAEMON["swarmblock-client daemon<br/>(unprivilegiert)"]
        ENF["swarmblock-client enforcer<br/>(CAP_NET_ADMIN)"]
        FW["nftables / ipset / ufw"]
        LOG --> DAEMON
        DAEMON -- "IPC (Unix-Socket):<br/>Sofortsperre, signierte Master-Nachrichten" --> ENF
        ENF --> FW
    end

    subgraph M["Master"]
        GRPC["gRPC-Listener :7443<br/>(Strict-mTLS, PQ-Kanalbindung)"]
        ENR["Enrollment-Listener :7444<br/>(TLS, Token, Kanalbindung)"]
        EVAL["Bewertung: ScoreBoard,<br/>Quorum, Trust, Policy"]
        DB[("SQLite master.db")]
        KS[("Keystore<br/>CA, Signaturschlüssel, TLS-Schlüssel")]
        API["Admin-REST-API :8443<br/>(TLS, API-Token / Panel-Session)"]
        MET["Metriken/Health :9464"]
        PEERL["Peer-Listener :7445<br/>(optional)"]
        GRPC --> EVAL --> DB
        ENR --> DB
        API --> DB
        EVAL -.-> KS
    end

    DAEMON -- "1. PushSignals (signierte Batches)" --> GRPC
    GRPC -- "2. Subscribe: signierte Snapshots/Deltas/Control" --> DAEMON
    DAEMON -. "einmalig: enroll" .-> ENR

    subgraph B["Remote-Bouncer"]
        BR["swarmblock-bouncer run"]
        PULL["Pull-Endpunkt (HTTPS, Bearer-Token)"]
        BR --> PULL
    end
    BR -- "Subscribe wie ein Client" --> GRPC
    BR --> CF["Cloudflare-Liste"]
    BR --> WAF["AWS WAF IPSets"]
    BR --> OPN["OPNsense-Alias"]
    PROXY["Reverse-Proxy / Konsumenten"] -- "GET /v1/snapshot, /v1/deltas, /v1/blocklist.txt" --> PULL

    CTL["swarmblockctl"] -- "REST + gepinnte CA" --> API
    PANEL["Webpanel (SPA)"] -- "/api/v1" --> API
    PROM["Prometheus"] --> MET

    M2["Peer-Master"] <-- "PeerEnvelope-Stream<br/>(mTLS, PQ, hybride Signaturen)" --> PEERL
```

### 2.2 Übersicht (ASCII-Fallback)

```
 Linux-Host (Client)                                   Master
+--------------------------------------+     +--------------------------------------------+
| Logquellen (Datei/journald/Syslog)   |     |  :7444 Enrollment (TLS, Einmal-Token)      |
|        |                             |     |  :7443 gRPC Strict-mTLS (Clients/Bouncer)  |
|        v                             |     |  :8443 Admin-REST (TLS, Token/Session) <---+--- swarmblockctl
|  swarmblock-client daemon (unpriv.)  |     |  :9464 /metrics, /healthz                  |<-- Prometheus
|     |  Erkennung -> Signal-Outbox    | (1) |  :7445 Peer-Listener (optional) <----------+--- anderer Master
|     +--------- PushSignals ----------+---->|      |                                     |
|     |                                | (2) |      v                                     |
|     +<-------- Subscribe: Snapshots, +-----+  Bewertung (ScoreBoard, Quorum, Trust)     |
|     |          Deltas, Control-Frames|     |      |                                     |
|     v  IPC (Unix-Socket)             |     |      v                                     |
|  swarmblock-client enforcer (CAP_    |     |  SQLite (master.db) + Keystore (CA,        |
|  NET_ADMIN, prüft Signaturen selbst) |     |  Master-Signaturschlüssel, TLS-Schlüssel)  |
|     v                                |     +--------------------------------------------+
|  nftables / ipset / ufw              |                      ^ Subscribe (wie ein Client)
+--------------------------------------+                      |
                                            +-----------------+----------------+
                                            | swarmblock-bouncer run           |
                                            |  -> Cloudflare / AWS WAF /       |
                                            |     OPNsense                     |
                                            |  -> Pull-Endpunkt (HTTPS) <------+--- Reverse-Proxys
                                            +----------------------------------+
```

### 2.3 Datenflüsse im Einzelnen

| Pfad | Richtung | Transport | Inhalt |
|---|---|---|---|
| Signale | Client-Daemon → Master (`:7443`) | gRPC, mTLS, TLS 1.3 nur X25519MLKEM768, Kanalbindung | `SignalBatch` (hybrid signiert, mit `batch_id`; Replay-Schutz) |
| Blockliste | Master → Client-Daemon → Enforcer | gRPC-Server-Stream `Subscribe`, dann IPC | signierter `BlocklistSnapshot`, `BlocklistDelta`, `ControlInfo`; der Daemon reicht sie **unverändert** an den Enforcer durch, der sie selbst prüft |
| Heartbeat | Client/Bouncer → Master | gRPC | Lebenszeichen (`last_seen`); ein Client hängt den Enforcer-Bericht an (Abschnitt 2.4) |
| Blockliste → extern | Master → Bouncer → Cloudflare/AWS WAF/OPNsense | gRPC, dann HTTPS-APIs der Ziele | Sollmenge aus der geprüften Blockliste |
| Pull | Konsument → Bouncer (Pull-Endpunkt) | HTTPS, TLS 1.3 nur X25519MLKEM768, Bearer-Token | `/v1/snapshot` (signiert), `/v1/deltas?from=N` (signiert), `/v1/blocklist.txt` (Text, CIDR je Zeile, unsigniert) |
| Verwaltung | `swarmblockctl` / Panel → Master (`:8443`) | HTTPS (REST, `/api/v1`), TLS 1.3 nur X25519MLKEM768 | Zonen, Policies, Clients, Decisions, Allowlists, Peers, API-Tokens, Benutzer, Audit |
| Föderation | Master ↔ Master (`:7445`) | gRPC-Stream, mTLS (Client-Zertifikat Pflicht), PQ, Kanalbindung | hybrid signierte `PeerEnvelope` mit Decisions (Hop-Kette) |
| Metriken | Prometheus → Master (`:9464`) | HTTP (optional Bearer-Token) | `/metrics`, `/healthz` |

Adressen sind die Werte der Beispielkonfiguration; alle Listener sind konfigurierbar.

---

### 2.4 Enforcer-Bericht im Heartbeat

Bei jedem Heartbeat fragt der Client-Daemon den Status seines Enforcers über den lokalen Socket ab (eine lokale
Anfrage, Timeout 5 s) und hängt ein `EnforcerReport` an `HeartbeatRequest.report`. Die Nachricht enthält:

* die Berichtszeit (Client-Uhr),
* betriebsrelevante Zähler: die kumulativen Zähler des Enforcers und die aktuellen Werte beim letzten Abgleich
  (`forwards_accepted` entfällt),
* Zustand: Backend-Name, Dry-Run wirksam, Listenversion, Fallback aktiv, Liste abgelaufen,
* höchstens 20 letzte Fälle, älteste zuerst: Art (`cut`, `rejected_budget`, `rejected_wide_limit`,
  `immediate_rejected_protected`, `immediate_rejected_limit`, `would_block`), Zielpräfix, Decision-ID (falls der Fall
  zu einer Decision gehört) und Zeit.

Antwortet der Enforcer nicht rechtzeitig, wird der Heartbeat ohne Bericht mit `enforcer_unreachable = true` gesendet.
Es entsteht kein zusätzlicher Verkehr: der Bericht fährt nur im ohnehin gesendeten Heartbeat mit. Eine leere Anfrage
bleibt gültig, ältere Clients und Bouncer sind daher nicht betroffen.

Der Enforcer hält seine Fälle in einem begrenzten Ringpuffer im Speicher mit 20 Einträgen (`CaseRing`). Ein Schnitt,
eine Ablehnung beim Abgleich oder ein Würde-sperren-Eintrag wird einmal erfasst, wenn er erstmals auftritt; jede
abgelehnte oder im Dry-Run gesetzte Sofortsperre wird bei ihrem Auftreten erfasst.

Master-Seite:

* **Validierung (streng):** Ein Bericht wird insgesamt verworfen, wenn ein Abschnitt fehlt, der Backend-Name leer, länger
  als 32 Bytes oder nicht druckbares ASCII ist, mehr als 20 Fälle enthalten sind, eine Fallart unbekannt ist, ein
  Präfix nicht parst, nicht kanonisch ist oder die falsche Länge hat, eine Decision-ID nicht 16 Bytes lang ist (oder
  leer) oder eine Zeit unplausibel ist (Berichtszeit mehr als 24 h hinter oder 5 min vor der Master-Uhr; Fallzeit mehr
  als 5 min vor dem Bericht oder mehr als 366 Tage davor). Jedes Verwerfen wird je Zone und Grund in
  `swarmblock_enforcer_reports_dropped_total` gezählt. Der Heartbeat gelingt in jedem Fall.
* **Fallzeit (nachsichtig):** ein Fall mit unplausibler Zeit (mehr als 5 min vor dem Bericht oder mehr als 366 Tage
  davor) wird übersprungen; der Rest des Berichts bleibt erhalten. Übersprungene Fälle zählt
  `swarmblock_enforcer_cases_skipped_total{zone, reason}`.
* **Anfragegröße:** eine Heartbeat-Anfrage größer als 16 KiB wird vor dem Dekodieren der Nachricht abgewiesen, mit
  gRPC-Status `RESOURCE_EXHAUSTED`, und in `swarmblock_heartbeat_rejected_total{reason="too_large"}` gezählt. Die
  Grenze setzt eine Hülle um den Client-Dienst, nur für die Methode `Heartbeat`; ein üblicher Bericht bleibt deutlich
  unter 2 KiB.
* **Speicherung:** der letzte gültige Bericht je Client, nur im Speicher. Ein gültiger Bericht ersetzt den vorherigen;
  das Flag „nicht erreichbar“ stammt aus dem letzten Heartbeat. Nach einem Neustart des Masters fehlt der Bericht bis
  zum nächsten Heartbeat mit Bericht (Einschränkung: keine persistierte Zusammenfassung). Der Zustand eines gesperrten
  oder entfernten Clients wird verworfen.
* **Alarme:** sechs Bedingungen, als Audit-Einträge (`alarm.<Bedingung>`, Akteur `system`) und als Zähler
  `swarmblock_enforcer_alarms_total{zone, condition}`; je Client und Bedingung höchstens einmal pro Stunde.
  * `enforcer_unreachable`: der Heartbeat meldet, dass der Enforcer nicht antwortete.
  * `list_expired_or_fallback`: die signierte Liste ist abgelaufen oder der Fallback-Zustand wird erzwungen.
  * `rejected_entries`: beim letzten Abgleich wurden Einträge abgelehnt (Teilbudget oder Limit breiter Blöcke).
  * `dry_run_unrequested`: Dry-Run ist auf dem Client aktiv, der Master fordert ihn aber nicht. Die Anforderung des
    Masters ist das ODER aus Master-, Zonen- und Client-Schalter, jeweils nur solange die Ablaufzeit in der Zukunft
    liegt. Ein lokales `dry_run = true` in `enforcer.toml` löst diesen Alarm daher aus. Ein Dry-Run allein durch das
    Startwarten (`awaiting-control`) zählt nicht.
  * `enforcer_awaiting_control`: der Client ist seit mehr als 15 Minuten in `awaiting-control`, gezählt ab dem ersten
    Bericht, der dies zeigte. Ein Bericht ohne diese Quelle setzt den Beginn zurück.
  * `enforcer_report_invalid`: fünf verworfene Berichte in Folge. Ein gültiger Bericht setzt den Zähler zurück;
    Heartbeats ohne Bericht tun das nicht.
* **Metriken:** je Zone (`swarmblock_enforcer_reports_total`, `swarmblock_enforcer_reports_dropped_total`,
  `swarmblock_enforcer_cases_skipped_total`, `swarmblock_enforcer_alarms_total`) und `swarmblock_heartbeat_rejected_total`
  ohne Zone, weil die Anfrage abgewiesen wird, bevor der Client bekannt ist. Keine Client-IDs oder Adressen als Labels.
* **Sichtbarkeit:** die REST-API liefert `enforcer_report` und `enforcer_unreachable` in der Client-Liste nur ab Rolle
  `operator`, also derselben Rolle, die die Adresse des Clients sieht. Viewer erhalten weder Bericht noch Fälle. Das
  Panel (Seite Clients) und `swarmblockctl client show` nutzen dieselben Daten.

Datenschutz (ADR-0013): Der Bericht enthält keine Hostnamen, keine Logs und keine Client-Adressen außer den Zielen der
Fälle.

## 3. Enrollment

Ein neuer Client (oder Remote-Bouncer) kennt anfangs nur ein **Einmal-Token**. Das Token
(`swbe1.…`) enthält: Einmal-Geheimnis, Zone, Fingerprint der Master-CA, Key-ID des hybriden
Master-Schlüssels und den öffentlichen Enrollment-Endpunkt (`enroll_public_endpoint`). Der Master
speichert nur den Hash des Tokens.

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant M as Master (Enrollment :7444)
    participant C as Client (swarmblock-client enroll, root)

    Admin->>M: token create --zone Z --kind client --ttl 15m
    M-->>Admin: swbe1.… (nur Hash gespeichert, an Zone/Art/Ablauf gebunden)
    Admin->>C: Token out-of-band (Datei oder stdin)
    C->>C: hybrides Schlüsselpaar (Ed25519+ML-DSA-65) und<br/>Ed25519-TLS-Schlüssel + CSR lokal erzeugen
    C->>M: TLS 1.3 (X25519MLKEM768), CA-Pinning per Fingerprint aus dem Token
    M-->>C: Server-Zertifikat + hybride Kanalbindung (Signatur über TLS-Exporter)
    C->>C: Kanalbindung prüfen; Master-Schlüssel gegen master_key_id aus dem Token prüfen
    C->>M: Enroll(Token-Geheimnis, CSR, hybrider Public Key, Proof-of-Possession)
    M->>M: Rate-Limit je IP, Größen, Schlüssel == gebundener Schlüssel,<br/>Proof (CTX_ENROLL), nicht widerrufen/doppelt, CSR-Prüfung,<br/>Token atomar einlösen
    M-->>C: Client-ID (serverseitig erzeugt), Zertifikat, CA, Status pending
    C->>C: erst jetzt speichern: Schlüssel 0600 unter state_dir/keys,<br/>gepinnte Werte in state.db, master.pub (root-eigen)
    Admin->>M: client approve --zone Z <client-id>
    M-->>Admin: Status active
    C->>M: danach: mTLS-Verbindung auf :7443 (Signale/Subscribe)
```

ASCII-Fallback:

```
Admin        Master (:7444)                         Client (enroll, root)
  | token create (Zone, kind, ttl)                        |
  |------------>|                                         |
  |<-- swbe1.… -|                                         |
  |------------------ Token out-of-band ----------------->|
  |             |                    Schluessel + CSR lokal erzeugen
  |             |<---- TLS 1.3 (PQ), CA-Pin (Token) ------|
  |             |----- Zertifikat + Kanalbindung -------->|
  |             |          Bindung + master_key_id pruefen|
  |             |<---- Enroll(Token, CSR, PubKey, Proof) -|
  |             | Limits, Proof, Token einloesen (atomar) |
  |             |----- Client-ID, Zertifikat, pending --->|
  |             |                    erst jetzt speichern |
  | client approve                                        |
  |------------>| status = active                         |
  |             |<=== mTLS :7443 (Signale/Subscribe) ====>|
```

Wichtige Eigenschaften (aus `crates/swarmblock-client/src/enroll.rs`,
`crates/swarmblock-master/src/enroll.rs`, `crates/swarmblock-core/src/enroll_token.rs`):

- Die CA aus der Antwort wird nur übernommen, wenn ihr Fingerprint dem Token entspricht.
- Private Schlüssel verlassen den Client nie; der Master stellt nur das Zertifikat aus.
- Bei jedem Fehler nach außen nur generische Meldungen; Details stehen im Master-Log.
- Ein Client ist nach dem Enrollment `pending`, bis ein Administrator ihn freigibt.
- Der Remote-Bouncer durchläuft denselben Ablauf (`swarmblock-bouncer enroll`, Token mit
  `--kind bouncer`); gepinnte Werte liegen unter `state_dir/pinned`.

---

## 4. Erkennung, Signal, Quorum, Decision, Verteilung, Enforcer

```mermaid
sequenceDiagram
    autonumber
    participant L as Logquelle
    participant D as Client-Daemon
    participant E as Client-Enforcer
    participant M as Master
    participant O as Weitere Clients derselben Zone
    participant B as Remote-Bouncer

    L->>D: Logzeile
    D->>D: signiertes Szenario-Paket: verankertes Regex, Gruppe ip,<br/>Never-Block/Allowlist verwerfen, Leaky-Bucket je Szenario
    alt eindeutiger Angriff (Szenario unambiguous) und Limit nicht überschritten
        D->>E: Sofortsperre (typisierte Einzeladresse, kurze TTL, nur lokal)
        E->>E: Prüfung: Never-Block, Allowlist, Limits, Dry-Run
        E->>E: Eintrag in nft-Set/ipset (nur auf diesem Host)
    end
    D->>D: Signal in persistente Outbox
    D->>M: PushSignals(SignalBatch, hybrid signiert, batch_id)
    M->>M: Identität aus Zertifikat, Rate-/Prüfkosten-Limits, Replay,<br/>Signatur, Signal-Validierung (Zeitfenster, Allowlist, Schutz eigener IPs)
    M->>M: ScoreBoard: Dedup, Score mit Trust-Gewichtung,<br/>Diversität (Quorum k, Hysterese), Schwelle T_local, Blockumfang
    M->>M: Decision (TTL mit Backoff), Trust-Anpassung
    M->>M: Snapshot/Delta erzeugen und hybrid signieren
    M-->>D: Subscribe-Stream: Delta
    M-->>O: Subscribe-Stream: Delta
    M-->>B: Subscribe-Stream: Delta
    D->>E: signierte Nachricht unverändert (IPC)
    E->>E: eigene Prüfung: Schlüssel, Signatur, Zone, Version (Rollback),<br/>valid_until; eigene Never-Block-Menge, Allowlist, Limits, Dry-Run
    E->>E: idempotenter Abgleich des Firewall-Sets
    E-->>D: Applied -> Cursor wird fortgeschrieben
    B->>B: gleiche Prüfungen, Sollmenge in Cloudflare/AWS WAF/OPNsense abgleichen
```

ASCII-Fallback:

```
Logzeile
  |
  v
Daemon: Szenario-Regex (verankert, Gruppe "ip") -> Never-Block/Allowlist filtern
  |   -> Leaky-Bucket je Szenario
  |   +-- eindeutiger Angriff & unter Limit --> Enforcer: Sofortsperre (nur dieser Host, kurze TTL)
  v
Outbox (persistent) --PushSignals (signiert, batch_id)--> Master
                                                           |
                      Identitaet, Limits, Replay, Signatur |
                      Dedup, Score*Trust, Quorum k,        |
                      T_local, Blockumfang                 v
                                                      Decision (TTL, Backoff)
                                                           |
                                          Snapshot/Delta, hybrid signiert
                                                           |
              +--------------------------+-----------------+----------------+
              v                          v                                  v
         Client A (Daemon)          Client B ...                      Remote-Bouncer
              | unveraendert (IPC)                                          |
              v                                                             v
         Enforcer: prueft SELBST (Schluessel, Signatur, Zone,        Cloudflare / AWS WAF /
         Version, valid_until, Never-Block, Allowlist, Limits,       OPNsense
         Dry-Run) -> nft-Set/ipset/ufw
```

Details:

- **Quellen** (`crates/swarmblock-client/src/source/`): Dateien (Tailer mit Rotations-/Truncate-
  Erkennung und persistenten Offsets), journald (über `journalctl` mit absolutem Pfad), Syslog (TCP, Absender-Allowlist; TLS optional, mit Client-Zertifikaten) sowie Container-Logs von Docker, Kubernetes und CRI (`docker.rs`, `kubernetes.rs`, `cri.rs`; der Docker-Reader läuft als eigener Dienst `swarmblock-docker-reader`).
- **Szenarien** (`scenario.rs`): TOML, vom Master-Schlüssel signiert als Paket
  (`scenario_package`), Versions-Rollback-Schutz. Patterns müssen verankert sein (`^…$`),
  die IP stammt nur aus der Gruppe `ip`. Zeilen mit Steuerzeichen werden verworfen.
- **XFF**: Nur wenn der direkte Peer ein konfigurierter Trusted Proxy ist (von rechts nach links).
- **Sofortsperre** (`[immediate]`): nur für Szenarien mit `unambiguous = true`, nur auf dem
  erkennenden Host, mit TTL- und Mengenlimit. Der Enforcer deckelt TTL, Rate und Anzahl zusätzlich
  und führt im Dry-Run keine neuen Einträge aus.
- **Bewertung** (`crates/swarmblock-core/src/scoring.rs`): Beobachtungen im Fenster mit
  Zeitzerfall (Halbwertszeit je Szenario), Deckel je Client, Gewichtung mit Trust, Dedup-Buckets;
  Quorum `k` aus der Zahl aktiver Clients (Stufen `k_tiers`, mit Hysterese); `confidence` aus
  Unabhängigkeitsgruppen (gleiches Subnetz); IPv6 wird auf `/64` aggregiert; TTL wächst bei
  Wiederholung exponentiell (`backoff_factor`) bis `ttl_max_secs`. Diese Parameter stehen in der
  Zonen-Policy (`swarmblockctl zone policy get/set`).
- **Verteilung**: Der Master erzeugt Snapshots und Deltas und signiert sie hybrid. Der
  interne Bus (`DecisionBus`) ist im Prozess (Broadcast je Zone).
  Ist der Master nicht erreichbar, bleiben die Sperren der zuletzt gültigen Liste bis zum eigenen Ablauf jeder Sperre wirksam, auch nachdem `valid_until` der Liste abgelaufen ist und nach einem Neustart oder Reboot (ADR-0025). Sie werden als `blocklist-entries.json` im State-Verzeichnis des Enforcers gespeichert, zusammen mit dem Dry-Run-Zustand des Masters. Nach einem Reboot werden sie ohne Control-Frame nur durchgesetzt, wenn dieser Zustand nicht Dry-Run war und der lokale Dry-Run aus ist; sonst gilt der Fail-Safe-Dry-Run. Sofortsperren und Sperren einer neuen Liste warten nach einem Reboot in jedem Fall auf ein Control-Frame. Ein Dry-Run, den der Master eingeschaltet hat, während der Enforcer offline war, ist nach einem Reboot nicht bekannt.
- **Manuelle Decisions** (`swarmblockctl decision block/allow/remove`) laufen durch dieselbe
  Verteilung; breite Präfixe nur für `admin` mit Begründung, mit TTL- und Mengenlimits.

---

## 5. Föderation (Peers)

Peering verbindet zwei Master **ohne gemeinsame CA**. Jeder Master importiert das *Peer-Angebot*
des anderen (`swarmblock-master peer export` → `swarmblockctl peer add`). Das Angebot ist öffentlich
(Master-ID, Endpoint, CA-Zertifikat, hybrider Public Key, Fingerprints); seine Echtheit stellt der
Out-of-band-Abgleich der Fingerprints sicher.

```mermaid
sequenceDiagram
    autonumber
    participant A as Master A (kleinere master_id: baut auf)
    participant B as Master B (nimmt an)

    Note over A,B: Beide haben das Peer-Angebot des anderen importiert (Pinning)
    A->>B: TLS 1.3 X25519MLKEM768, Client-Zertifikat A, Kanalbindung (Strict)
    B->>B: nur gepinnter, aktivierter, nicht widerrufener Peer; Zertifikat von der<br/>für A gepinnten CA; Rolle/Modi aus der Peer-Tabelle
    A->>B: Stream von Signed(PeerEnvelope): Sequenznummer, Fenster, Decision(s)
    B->>B: (a) Peer-Status, receive_mode=none -> verwerfen<br/>(b) Limits, Größe, key_id, Hop-Limit<br/>(c) Replay (Sequenz, valid_from/until)<br/>(d) Hüllen-Signatur (Ed25519 + ML-DSA-65) -> Sequenz persistieren
    B->>B: Herkunft: Origin-Signatur und Hop-Kette prüfen;<br/>Annahme-Policy (Szenarien, Score, TTL, Mindest-Trust, Zielzonen);<br/>Schutz eigener Adressen/Allowlist
    B->>B: Quorum auf Peer-Ebene je (Zone, Ziel): k_peer unabhängige Stimmen,<br/>Summe >= t_peer; Quellen-Limits je Peer
    alt receive_mode = apply und Quorum erfüllt
        B->>B: Decision übernehmen (source=peer), an Clients der Zone verteilen
    else receive_mode = observe
        B->>B: nur speichern/anzeigen, nie verteilen
    else receive_mode = none
        B->>B: sofort verworfen
    end
    opt Weiterleitung (forward_policy, send_enabled)
        B->>B: Hop anhängen (add_hop), Hop-Limit prüfen,<br/>nie an Peers der Kette oder an beteiligte Absender
    end
```

ASCII-Fallback:

```
Master A (kleinere master_id)                 Master B
  | --- mTLS, PQ, Kanalbindung (Strict) --------> |  nur gepinnte, aktive Peers
  | --- Signed(PeerEnvelope{Seq, Fenster, Decision}) -->
  |                                               | (a) Peer/Modus  (b) Limits, Hop-Limit
  |                                               | (c) Replay      (d) Signatur -> Seq speichern
  |                                               | Origin-Signatur + Hop-Kette, accept_policy,
  |                                               | Schutz eigener Adressen
  |                                               | Quorum je (Zone, Ziel): k_peer Stimmen,
  |                                               |   Summe >= t_peer, Quellen-Limits
  |                                               +--> apply:   Decision (source=peer) -> Clients
  |                                               +--> observe: nur speichern/anzeigen
  |                                               +--> none:    verworfen
  |                                               | forward: add_hop, Hop-Limit, nie zurueck
```

Details (aus `crates/swarmblock-master/src/peer/`):

- **Wer verbindet?** Die Seite mit der lexikografisch kleineren `master_id` wählt sich ein
  (Backoff mit Jitter); die andere akzeptiert nur. Je Peer-Paar genau ein Stream.
- **Senden**: nur eigene Decisions mit `action = block`, `shareable = true` und nur an Peers mit
  `send_enabled`. Schmale manuelle Blocks (bis /24 bzw. /64) gehen mit `single_source = true` hinaus,
  da sie kein Diversitäts-Quorum haben; breite Admin-Blocks (`admin_wide`) verlassen den Master nie.
  Übernommene fremde Decisions werden nur nach `forward_policy` weitergereicht.
- **Empfangsmodi** `apply` / `observe` / `none` (Import-Voreinstellung: `none`, kein Senden,
  Rolle `peer`, Trust `untrusted`).
- **Annahme-Policy** (`--accept-policy`, JSON): `scenarios`, `max_ttl_secs`, `min_score`,
  `min_trust_level`, `target_zones`. Ohne Eintrag wird nichts angenommen.
- **Weiterleitungs-Policy** (`--forward-policy`, JSON): `only_local`, `min_score`, `scenarios`,
  `max_ttl_secs`.
- **Quorum auf Peer-Ebene** (Zonen-Policy, Abschnitt `peer`): `k_peer` (Standard 2), `t_peer`,
  `single_source_weight`, `window_secs`, `max_ttl_secs`, `include_local_score`. Eine Stimme ist der
  Ursprung (`operator_id`, sonst Master-ID); Beiträge desselben Betreibers oder Absenders zählen
  als **eine** Stimme. `single_source`-Beiträge zählen nie auf `k_peer`. Mit `community_counts_as_quorum = true` (boolesch, Standard `false`, im selben Abschnitt) zählt ein Community-Block allein als volles Quorum, wenn der Sender die Rolle `upstream_community` hat, der Origin gleich dem Sender ist (nicht weitergeleitet, keine Provenance-Hops), die Entscheidung nicht `single_source` ist, die Quelle Community und die Aktion Block ist und das `base_weight` des Senders mindestens `t_peer` beträgt. Accept-Policy und Never-Block gelten weiterhin (siehe [SETUP Abschnitt 10](SETUP.md#10-peering-zweier-master)).
- **Quellen-Limits** je Peer: `source_max_new_per_hour`, `source_max_covered` (überschreibbar je
  Peer über `--rate-limits`).
- **Trust-Rückkopplung**: Abzug bei lokal verworfenen/entfernten Peer-Decisions, Zuwachs nur bei
  lokaler Bestätigung (Konfiguration `[peer]`: `trust_penalty`, `trust_gain`, `trust_floor`,
  `trust_cap`).
- **Missbrauchsschutz**: Sendet ein Peer 50 ungültige Nachrichten (Signatur-, Prüf- oder Formatfehler) innerhalb von 10 Minuten, trennt der Master die Verbindung, sperrt Wiederverbindungen 30 Minuten lang, zieht einmal Trust ab und meldet einen Alarm (Audit `peer.abuse_disconnect`). Die Werte sind feste Konstanten, keine Konfiguration. Gezählt wird nur, wofür der sendende Peer verantwortlich ist: Hüllen-Signatur und Schlüssel, fehlerhafte oder übergroße Nachrichten, ungültige Bodies von Decisions, deren Origin der Absender selbst ist. Ein ungültiger Body mit fremdem Origin zählt ebenfalls, außer seine Herkunftskette ist gültig und endet beim Absender: dann hat der Origin ihn signiert, und der Fehler liegt bei ihm (`relayed_invalid`, nicht gezählt). Eine Kette mit einem Signaturschlüssel, den dieser Master nicht kennt, zählt ebenfalls nicht (`unknown_origin` oder `unknown_hop`): Der Master kennt den Schlüssel des Origins möglicherweise einfach nicht, etwa bei einer Community-Entscheidung, die ohne Community-Pin weitergereicht wurde, daher lässt sich der Fehler nicht dem Absender zuordnen. Zählen würde nichts schützen, denn ein Absender könnte den Body gültig machen und trotzdem das nicht gezählte `unknown_origin` erhalten; die Nachrichten- und Prüfbudgets je Peer begrenzen diesen Fall. Eine Kette mit bekannten Schlüsseln, die fehlschlägt (falsche Signatur, falsche Origin-Identität, unterbrochene Kette), oder eine gültige Kette, deren letzter Hop nicht der Absender ist, zählt. Hop-Limit- und Zeittoleranz-Fehler zählen nicht. Erreicht die letzte Nachricht einer Sitzung die Schwelle, wird sie am Ende dieser Sitzung genau einmal ausgeführt.
- **Not-Aus**: `swarmblockctl peer withdraw <id>` zieht alle von diesem Peer übernommenen
  Decisions zurück; `disable` trennt Streams; `remove` setzt den Schlüssel auf die Sperrliste.
- **Widerruf an Peers**: Entfernt der Master eine eigene geteilte Decision (Admin-Remove, Allow-Override,
  Allowlist-Änderung oder Ausschneiden), wird die Rücknahme signiert an die Peers mit `send_enabled` gesendet.
  Gilt auch für geteilte manuelle Blocks. Die Rücknahme wird vor dem Entfernen gespeichert (fail-closed). Bei einer Allowlist-Änderung erfolgen Entfernen und Speichern der Teile in einer Transaktion; schlägt Widerruf oder Ersatz einer Decision fehl, bleibt sie unverändert, wird auditiert (`allowlist.adjust_decision_failed`) und in `decisions_failed` gezählt.
- **Community-Disputes** (Gegen-Evidenz zu Community-Decisions): Ein Dispute ist signiert und trägt das Feld `automatic`, das nur der Sub-Master bei einem lokalen Allowlist-, Allow- oder Eigen-Client-Treffer setzt. Automatische Disputes werden gespeichert und angezeigt, pausieren aber nichts, zählen nicht im Quorum und kosten keinen Trust. Automatische Disputes haben ein eigenes Stundenbudget je Operator (gleiches Limit wie manuelle), verbrauchen also nie das manuelle Budget; ein Hinweis, dessen Versand fehlschlägt, wird beim nächsten Treffer erneut gesendet. Manuelle Disputes, auch mit einem Grund wie `allowlisted`, pausieren die Verteilung und zählen im Quorum; ein falscher manueller Dispute kostet Trust, sobald die Decision später unabhängig bestätigt wird. Ein manuelles Quorum zieht eine unbestätigte Decision zurück und bestraft die Beitragenden. Ist die Decision bereits bestätigt, zieht das Quorum sie nicht zurück: Der Community-Master markiert sie als `review_needed`, alarmiert und schreibt `community.dispute_review`, und der Admin entscheidet über den Rückzug ohne Trust-Abzug.
- **Noch nicht fertig**: Widerruf von Zertifikaten und Schlüsseln an Peers (Widerruf von Entscheidungen ist umgesetzt). Siehe [STATUS.md](STATUS.md), Abschnitte 2 und 3.

---

## 6. Vertrauens- und Sicherheitsmodell

### 6.1 Post-Quanten-Hybrid

| Ebene | Verfahren | Fundstelle |
|---|---|---|
| Schlüsselaustausch (TLS) | TLS 1.3, **ausschließlich `X25519MLKEM768`**, Cipher-Suites AES-256-GCM/ChaCha20-Poly1305, keine Session-Wiederaufnahme | `swarmblock-core/src/tls.rs` (`crypto_provider`); gilt für die eigenen Wege von Swarmblock: Datenpfad, Enrollment, Admin-API, Peering, Pull-Endpunkt und `swarmblockctl` |
| Signaturen | **hybrid: Ed25519 UND ML-DSA-65**, beide müssen gültig sein; Domänentrennung durch Kontext-Label je Nachrichtentyp | `swarmblock-core/src/crypto.rs` |
| Zertifikate | klassisch (Ed25519, rcgen), interne CA je Master; PQ-Absicherung der Authentifizierung durch die Kanalbindung | `swarmblock-core/src/pki.rs` |
| Kanalbindung | Beide Seiten signieren hybrid über TLS-Exporter-Wert, Rolle und Zertifikat-Fingerprint (`Strict`-Modus: gegen gepinnten hybriden Schlüssel) | `swarmblock-core/src/channel_binding.rs` |
| Syslog-Absender (Client `[sources.syslog]`) | TLS 1.3, `X25519MLKEM768` bevorzugt, klassisch `X25519` als Fallback; nur `X25519MLKEM768` mit `tls_pq_only = true` | `swarmblock-client/src/source/syslog.rs` (`build_tls_config`) |
| Zugangsportal für Browser (HTTPS) | TLS 1.3, `X25519MLKEM768` bevorzugt, Fallback `X25519`, P-256, P-384 (Browser bieten nicht alle Hybrid-Schlüsselaustausch an) | `swarmblock-master/src/access/portal/listener.rs`, `swarmblock-core/src/tls.rs` (`portal_server_config`) |
| SMTP-Relay (Anmeldelinks) | `X25519MLKEM768` bevorzugt, klassische Gruppen bleiben als Fallback | `swarmblock-master/src/access/portal/mail.rs` |
| OIDC-Anbieter | `X25519MLKEM768` bevorzugt, Fallback `X25519`, P-256, P-384; best effort, der Anbieter entscheidet | `swarmblock-master/src/access/portal/oidc.rs` |

Die eigenen Wege von Swarmblock (erste Zeile) fallen nie auf klassischen Schlüsselaustausch zurück. Die externen Wege oben bevorzugen `X25519MLKEM768` und fallen auf klassische Gruppen zurück, weil die Gegenseite hybriden Schlüsselaustausch nicht unbedingt anbietet.

Kontext-Labels (`CTX_*`) sind je Nachrichtentyp eindeutig (Signalbatch, Decision-Origin, Hop,
Snapshot, Delta, ControlInfo, PeerEnvelope, Enroll-Proof, Szenario-Set, Kanalbindung, Widerruf).
Ein Test erzwingt Eindeutigkeit, damit Signaturen nicht typübergreifend verwendet werden können.

### 6.2 Wer vertraut wem

```
Master-CA (pro Master)  --stellt aus-->  Client-/Bouncer-Zertifikate (Default 7 Tage)
Master-Signaturschluessel (hybrid) --signiert--> Blocklisten, Control-Frames, Szenario-Pakete
Client/Bouncer pinnen: Master-CA (Fingerprint aus Token) + hybriden Master-Schluessel (Key-ID aus Token)
Master pinnt Peers gegenseitig: CA + hybrider Schluessel je Peer (keine gemeinsame CA)
Enforcer pinnt: master.pub (root-eigene Datei), nicht den Daemon
```

### 6.3 Privilegientrennung Daemon/Enforcer

- **Daemon** (`swarmblock` Benutzer, keine Capabilities, `RestrictAddressFamilies=AF_INET AF_INET6
  AF_UNIX`): parst Logs, spricht mit dem Master. Ein Fehler hier führt nicht zu Root-Rechten.
- **Enforcer** (`CAP_NET_ADMIN`, nur `AF_UNIX AF_NETLINK`, kein IP-Netz): nimmt über den
  Unix-Socket nur typisierte Einzeladressen (Sofortsperren) und **unverändert durchgereichte,
  signierte** Master-Nachrichten an. Er prüft Schlüssel, Signatur, Zone und Version **selbst**,
  berechnet die Sperrmenge mit **eigener** Never-Block-Menge und Allowlist. Es gibt kein Flag, das
  Prüfungen abschwächt. Der Socket ist 0660 mit `SO_PEERCRED`-Prüfung gegen `ipc.peer_uid`/`peer_gid`.
- Konfig- und Schlüsseldatei des Enforcers (`enforcer.toml`, `master.pub`) werden abgelehnt, wenn
  sie Symlinks sind, group-/world-writable, nicht root/Enforcer-eigen oder dem IPC-Peer-UID
  (Daemon-Benutzer) gehören. Deshalb muss `enroll` als root laufen.

### 6.4 Rollback-Schutz

- Blocklisten tragen eine monotone Version; Snapshots/Deltas mit alter Version werden verworfen.
  Der Enforcer persistiert die zuletzt akzeptierte Version (`state_dir`, Standard
  `/var/lib/swarmblock-enforcer`), damit der Schutz Neustarts übersteht.
- Der Bouncer führt eine Versionsdatei im Zustandsverzeichnis; `run --reset-rollback-state`
  setzt sie bewusst zurück (z. B. nach Reset des Masters).
- Szenario-Pakete tragen eine monotone `version` (gepinnt in `state.db`).
- Peer-Hüllen tragen persistierte, monotone Sequenznummern; Signaturen werden vor der
  Persistierung der Sequenz geprüft.
- `valid_until` begrenzt jede Blockliste/jedes Control-Frame zeitlich (Standard 1 h).

### 6.5 Dry-Run

Dry-Run (Einführungsphase): Bewertung und Verteilung laufen unverändert; Clients/Bouncer setzen
nur **keine neuen Sperren** durch.

- **Wirksam ist die Oder-Verknüpfung** aus: lokalem Schalter (`dry_run` in `enforcer.toml` bzw.
  `bouncer.toml`), Master-Schalter (`master dry-run`), Zonen-Schalter (`zone dry-run`) und
  Client-/Bouncer-Schalter (`client dry-run`, an die Client-ID gebunden).
- Master-, Zonen- und Ziel-Schalter reisen als hybrid signierter **Control-Frame** (mit Version,
  `valid_until`, optional `until` je Schalter). Der lokale Schalter steht nur in der Datei und ist
  nur für root änderbar.
- **Fail-safe**: Solange noch nie ein gültiger Control-Frame akzeptiert wurde, gilt Dry-Run
  (`AwaitingControl`). Ein frisch gestarteter Client sperrt also nichts, bevor der Master seinen
  Zustand signiert mitgeteilt hat.
- Läuft `valid_until` des Control-Frames ab, bleibt der zuletzt gültige Zustand bestehen (kein
  Scharfschalten durch bloßen Ablauf der Signaturgültigkeit). Ist der Master dabei nicht erreichbar,
  gibt es zusätzlich den Alarm `ControlExpired` (Log/Status).
- Im Dry-Run: keine neuen Einträge (auch keine Sofortsperren); Entfernungen laufen weiter;
  bestehende Einträge laufen per TTL aus. Beim Verlassen wird die Sollmenge als Initial-Abgleich
  gesetzt. `dry_run_max_secs` (Enforcer) begrenzt die Dauer optional.
- Der Remote-Bouncer liefert im Dry-Run über den Pull-Endpunkt keine neuen Sperreinträge aus.

### 6.6 Allowlist und Never-Block

- **Eingebaute Never-Block-Menge** (immer aktiv, nicht abschaltbar): Loopback, RFC 1918, Link-Local,
  CGNAT, ULA, Multicast, Dokumentationsnetze, reservierte Bereiche.
- **Enforcer**: zusätzlich Master-Endpunkte (`master_endpoints` – mindestens einer Pflicht,
  damit der Master nie gesperrt wird), eigene Interface-Adressen, Default-Gateway und DNS-Resolver (Ableitung in `protect.rs`),
  lokale `allowlist`.
- **Master**: globale und zonenbezogene Allowlists (`[allowlist]` in `master.toml` sowie per API
  `PUT …/allowlist`). Per API darf `operator` höchstens /24 (v4) bzw. /64 (v6) eintragen; breiter nur
  `admin` mit Begründung; Untergrenze für alle /16 bzw. /32. Signale auf Allowlist-Adressen werden
  verworfen und senken den Trust des Meldenden bei Häufung.
- **Verteilung**: Die Master-Allowlist der Zone (global und zonal, ohne eingebaute Netze) gelangt im signierten
  Snapshot bzw. Delta zu Clients, Bouncern und Bouncer-Agents und wird dort zusätzlich zu den lokalen Listen
  ausgeschnitten. Eine Änderung per API erreicht laufende Abonnements als neuer signierter Snapshot; Empfänger
  verwerfen überlange oder ungültige Allowlists (höchstens 2.000 Einträge) vollständig.
- **Blockumfang** nie breiter als /24 (v4) bzw. /64 (v6) automatisch; breite manuelle Blocks nur
  durch `admin`, mit TTL-Deckel (`admin_wide_max_ttl`, Standard 7 Tage) und Mengenlimit
  (`max_admin_wide_blocks`). Manuelle Blocks werden um Allowlist-Einträge ausgeschnitten. Eine Allowlist-Änderung, die einen `admin_wide`-Block in zu viele Teile zerlegen oder ihn ganz aufheben würde, wird mit 422 (`admin_block_fragmented`) abgelehnt, bevor etwas gespeichert wird; beim Start bleibt ein solcher Block unverändert.
- **Master, zusätzlich nie gesperrt**: Admin-/Management-Netze (`admin_allowed_networks`, `admin_allowed_sources`;
  ein Wildcard `/0` zählt nicht), Adressen der konfigurierten Peers und Community-Master (Hostnamen beim Start,
  bei Änderungen und alle 10 Minuten neu aufgelöst, bei Fehlschlag bleiben die letzten Adressen) sowie Adressen
  aktiver eigener Clients der Zone. Manuelle Blocks schneiden diese Bereiche aus; die Antwort nennt sie
  (`cut_out`). Eine Client-Adresse, die wegen voller Tabelle (100.000 Einträge) nicht gemerkt werden kann, ist
  ungeschützt; der Master meldet das als Alarm (höchstens einmal je Minute).
- **Eigene Adressen des Master-Hosts**: die Host-Adressen (`/32`, `/128`) seiner Netzwerkschnittstellen und seiner Standard-Gateways (IPv4 und IPv6) werden in keiner Zone gesperrt. Loopback-, Link-Local-, Multicast- und unspezifizierte Adressen bleiben außen vor, weil das eingebaute Set sie abdeckt. Sie werden beim Start vor dem Start-Durchlauf und im 10-Minuten-Job gelesen. Eine neue Interface-Adresse schützt neue Blocks beim nächsten Lesen und schneidet bestehende Blocks sofort aus (Auslöser `own_address_changed`); eine entfernte Adresse verlässt das Set. Ein Standard-Gateway schützt neue Blocks beim nächsten Lesen, schneidet bestehende Blocks aber erst aus, wenn es in zwei aufeinanderfolgenden Lesevorgängen gesehen wurde, weil es aus dem lokalen Netz beeinflussbar ist (IPv6-Router-Advertisements, ein falscher DHCP-Server). Ein fehlgeschlagenes Lesen behält das zuletzt bekannte Set und protokolliert eine Warnung. Ablehnungen, Audit-Einträge und Metriken nennen diese Art `own_address` (nicht `peer` oder `admin network`). In einem Container sind das die Adressen des Containers; siehe [SETUP](SETUP.md).
- **Nachträgliches Never-Block** (`allowlist_apply.rs`): Ändert sich die geschützte Menge einer Zone, werden bestehende aktive Sperren wie bei einer Allowlist-Änderung angepasst: ganz geschützte Sperren werden zurückgezogen, teilweise geschützte durch die Restteile ersetzt (eine Store-Transaktion, Rücknahme an die Peers zuerst, fail-closed). `admin_wide`-Sperren werden nie zurückgezogen; würde das Schneiden keinen oder zu viele Teile ergeben, bleiben sie unverändert und erzeugen den Audit-Alarm `alarm.admin_wide_block_kept` (höchstens einmal je Sperre und Auslöser-Ursache). Die geschützte Menge für bestehende Sperren enthält nur die **bestätigten** Client-Adressen, und nur solange der Client dort ist; ein Client, der seine bestätigte Adresse verlassen hat, schützt dort nichts, bis er zurückkehrt (die Bestätigung bleibt gespeichert). Siehe nächster Punkt. Auslöser: Client-Freigabe (die Adresse, mit der der Client bekannt ist, in dieser Zone), Bestätigung einer Client-Adresse (`protect-address`), ein literaler IP-Peer-Endpoint, der hinzukommt oder sich ändert (sofort), per DNS aufgelöste Peer-Adressen (siehe unten) und der Start (Vollprüfung aller Zonen; die Admin-Netze werden nur beim Start gelesen). Auslöser, die bestimmte Netze hinzufügen, planen nur gegen diese Netze über die indizierte Store-Abfrage; Start und Wiederholungen prüfen die ganze Zone. Jeder Lauf schreibt `never_block.adjust_decisions` (Absicht: Auslöser, Ursache mit Client-ID und Adresse bzw. Peer-ID und hinzugekommenen Netzen, geplante Zählwerte) und einen Folgeeintrag `never_block.adjust_result` (Endzählwerte; `completed` oder `partial`). Rücknahmen eines solchen Laufs tragen den Grund `never_block_change` und kosten keinen Peer-Trust. Eine fehlgeschlagene Entscheidung wird als `never_block.adjust_decision_failed` auditiert, ein fehlgeschlagener Lauf als `alarm.never_block_adjust_failed`; der Bereich bleibt offen. Der Retry-Job prüft alle 10 Minuten und führt jeden offenen Bereich mit einer Vollprüfung aus, sobald sein eigener Backoff fällig ist: 10 Minuten nach dem ersten Fehlschlag, je weiterem Fehlschlag verdoppelt, höchstens 6 Stunden. Ein fehlgeschlagener Retry alarmiert beim ersten Fehlschlag und danach einmal am Tag, solange der Bereich weiter fehlschlägt (Never-Block: `alarm.never_block_adjust_failed`; Allowlist: `alarm.allowlist_adjust_failed`). Der Retry läuft in einer eigenen Task und blockiert die übrigen Jobs nicht. Eine Rückkehr zur bestätigten Adresse schneidet automatisch nach: kehrt ein Client, der sich entfernt hatte, zu seiner bestätigten Adresse zurück, werden die dort inzwischen entstandenen abdeckenden Sperren sofort in einer eigenen Task geschnitten, mit dem Auslöser `client_address_returned`, unter demselben Rate-Limit wie die Adressprüfungen. Die Rückkehr-Schnittung läuft nur, solange der Client an der bestätigten Adresse ist, und die Task prüft das vor dem Schneiden erneut unter `allowlist_lock`. Der Allowlist-Retry prüft den globalen Bereich und die Zonen-Bereiche getrennt; der Never-Block-Retry führt eine globale Vollprüfung über alle Zonen aus. Eine neue Sperre und der Anpassungslauf laufen unter `allowlist_lock` (Lese- und Schreibseite), sodass keine Sperre gespeichert werden kann, die gegen die alte Menge berechnet wurde.
- **Änderung der Client-Adresse:** Eine geänderte Client-Adresse schützt nur NEUE Sperren; bestehende Sperren werden nicht automatisch geändert, sodass ein kompromittierter Schlüssel, der von wechselnden Adressen aus verbindet, keine Sperren aufheben kann. Decken aktive Sperren der Zone die neue Adresse ab, schreibt der Master eine Warnung und den Audit-Alarm `alarm.client_address_changed` (Zone, Client-ID, alte und neue Adresse, Anzahl betroffener Entscheidungen). Die Prüfung läuft je Client höchstens alle 10 Minuten; übersprungene Prüfungen werden gezählt, und der Audit-Eintrag wird je Client höchstens einmal pro Stunde geschrieben. Jeder Eintrag nennt die übersprungenen Prüfungen und die seit dem letzten Eintrag nicht auditierten Adressen. Der offene Alarm folgt der geprüften Adresse; eine übersprungene Adresse ändert ihn nicht; sie wird aber gemerkt (höchstens 16 je Client, die jüngsten) und bei der nächsten freien Prüfung geprüft, auch wenn der Client wieder bei der geprüften Adresse ist; ihr Alarm nennt diese Adresse. Mehr als 10 übersprungene Prüfungen innerhalb einer Stunde schreiben einen Eintrag `alarm.client_address_checks_skipped`, auch ohne Alarm. Der Schutz folgt der zuletzt gesehenen Quelladresse, sodass ein Client, der zwischen zwei Adressen wechselt (Dual-Stack, NAT), nur an der aktuellen geschützt ist. Nach einem Neustart werden Prüfungen für vor dem Neustart übersprungene Adressen nicht übernommen. Das Panel zeigt neben dem Bestätigen-Button die bisher bestätigte Adresse und die Anzahl der abdeckenden Sperren. Ein Administrator bestätigt die Adresse mit `POST /api/v1/zones/{zone}/clients/{client}/protect-address` (Rolle `operator`, also die Rolle, die Clients freigibt und Zonen-Allowlists ändert; beide brauchen sie, daher ist es die strengere Rolle), mit dem Panel-Button „Adresse bestätigen“ oder `swarmblockctl client protect-address`. Der Body nennt die geprüfte Adresse; weicht die aktuelle Adresse ab, antwortet der Master mit 409, sodass nie eine veraltete Adresse bestätigt wird. Die Absicht wird vor der Änderung auditiert; die bestätigte Adresse übersteht Neustarts. Eine Bestätigung schließt den offenen Alarm nur, wenn er zu dieser Adresse gehört. Das Entfernen eines Clients löscht seine bestätigte Adresse und seinen Alarmzustand; die Freigabe (`approve`) nimmt die geprüfte Adresse als `expected_address` entgegen: weicht die Adresse des Clients ab, bleibt er `pending` und die Anfrage schlägt mit 409 fehl.
- **Per DNS aufgelöste Peer-Adressen:** Neue Sperren schützen sofort. Eine bestehende Sperre wird für eine aufgelöste Adresse nur angepasst, wenn die Adresse in zwei aufeinanderfolgenden Abfragen auftritt und seit ihrem ersten Auftreten mindestens 30 Minuten vergangen sind (Abfragen alle 10 Minuten und bei jeder Änderung der Peers), und höchstens 16 Adressen je Peer-Endpoint und Stunde werden angepasst. Darüber hinaus wird die Adresse nicht angepasst und der Alarm `alarm.peer_address_adjust_capped` geschrieben, höchstens einmal je Endpoint und Stunde. Ein Endpoint, der bei einer Abfrage fehlt, behält seinen letzten Cache. Vom Administrator gesetzte literale IP-Endpoints werden sofort angepasst.

### 6.6a Bekannte Dienste (Anbieterlisten)

- **Quelle**: jeder Eintrag `[[known_services]]` (`known_services.rs`) wird über HTTPS beim Anbieter geladen, mit dem
  gehärteten Client der Anbieter-Verbindungen (`access/portal/oidc.rs`, `http_client`): TLS 1.3 mit Zertifikatsprüfung,
  keine Weiterleitungen, kein Proxy, nur öffentliche Adressen, 1 MiB je URL. Alle URLs eines Dienstes müssen gelingen.
- **Prüfung**: der Inhalt wird gelesen (JSON: jede Zeichenkette, die ein Netz ist; sonst die durch Leerzeichen getrennten
  Token der Zeilen ohne Kommentare). Jedes Netz muss kanonisch, öffentlich und höchstens /8 (IPv4) beziehungsweise /19
  (IPv6) breit sein; ein Verstoß verwirft den Abruf. Enthaltene und benachbarte Netze werden zusammengefasst.
- **Übernahme**: die erste Liste und eine Änderung von mehr als 20 % der Einträge oder des abgedeckten Adressraums einer
  Familie werden als ausstehend gespeichert und brauchen eine Bestätigung durch den Operator
  (`POST /api/v1/known-services/{name}/confirm` mit der Prüfsumme des ausstehenden Stands; 409, wenn sie sich geändert
  hat). Eine kleinere Änderung wird sofort übernommen. Der Audit-Eintrag wird vor der Änderung geschrieben
  (fail-closed).
- **Einordnung**: Einträge mit `scope = "global"` bleiben von der API-Allowlist getrennt (`Allowlists::services`, damit
  sich `GET` und `PUT` der Allowlist nicht vermischen), schützen aber wie die Allowlist und gelangen in die signierte
  Allowlist an die Clients. Eine Übernahme läuft über `apply_allowlist_change` und die Versionserhöhung. Einträge mit
  `scope = "community"` speisen die Community-Allowlist (`PeerHub::reload_community_allow`).
- **Grenze**: die globale Liste einer Zone (API-Einträge und Einträge bekannter Dienste) bleibt innerhalb der 2.000
  Einträge der signierten Liste. Eine Übernahme, die sie überschreiten würde, wird abgelehnt (`alarm.known_service_refused`),
  ebenso ein `PUT`, das sie überschreiten würde.
- **Speicherung**: der Zustand eines Dienstes liegt in der Zustandstabelle (Zeitpunkte der Übernahme und der ausstehenden
  Liste, letzter Erfolg, letzter Fehler, Zeitpunkt des letzten Alarms). Die Eintragslisten sind Zeilen der Allowlist
  (`known:<name>`, `known:<name>:pending`), weil ein Zustandswert auf 4 KiB begrenzt ist. Ein aus der Konfiguration
  entfernter Dienst wird beim nächsten Start nicht mehr geladen.
- **Sperren**: Abrufe laufen ohne Sperre. Entscheiden und Übernehmen laufen unter `allowlist_lock` (Schreibseite).

### 6.7 Quellen-Limits und Missbrauchsschutz

- Enrollment: Rate-Limit je Quell-IP (`enroll_per_minute`, `enroll_burst`), Größenprüfungen,
  Token einmalig und befristet.
- Datenpfad: Push-/Subscribe-/Heartbeat-Raten je Client, Prüfkosten-Budget (Signaturprüfungen),
  Batch- und Größenlimits, Streams je Client begrenzt.
- Trust je Client (Start niedrig, wächst nur durch Bestätigung durch andere unabhängige Clients,
  Abzug bei Allowlist-Treffern/Fehlverhalten).
- Peers: Rate-Limits und Prüfkosten-Budget je Peer, Quellen-Limits (`source_max_*`), begrenzter
  Quorum-Speicher je Absender/Stimme, Hop-Limit.
- Admin-API: Quell-Netz-Beschränkung (`admin_allowed_networks`/`admin_allowed_sources`),
  Fehl-Auth-Sperre, Login-Sperre je (Benutzer, Quelladresse), Schreib-Rate-Limits, Origin-Prüfung
  schreibender Anfragen, Argon2id-Passwörter, TOTP, Sessions (30 min Inaktivität / 8 h absolut,
  Cookie `__Host-swb_session`, CSRF-Header).
- Keystore: Verschlüsselte Dateien mit Passphrase (Datei/Credential bevorzugt); CA-, Signatur- und
  TLS-Schlüssel getrennt.

### 6.8 Bekannte Einschränkungen des Sicherheitsmodells

- Laufzeiten der Zertifikate: Client- und Bouncer-Zertifikate laufen nach `cert_validity_client` ab (Standard 7 Tage), sofern sie nicht vor Ablauf erneuert werden; Client-Daemon und Bouncer erledigen das selbst. Das Serverzertifikat des Masters gilt 365 Tage und wird erneuert, wenn es fällig ist (siehe [STATUS.md](STATUS.md)).
- Verbindungen des Bouncers zu externen APIs (Cloudflare, AWS, OPNsense) sind nur „best effort“
  PQ-geschützt; diese Ziele können die Master-Signatur nicht selbst prüfen. Der Bouncer ist dort
  die vertrauenswürdige Komponente. Die Ziel-Backends sind nicht gegen echte APIs getestet.
- Die Textliste des Pull-Endpunkts (`/v1/blocklist.txt`) ist unsigniert.

---

## 7. Zugangs-Master und Zugangsportal

Kleine Setups betreiben keine eigene Community. Sie treten einem **Zugangs-Master** bei: einem Master mit `[access] enabled = true`. Der Zugangs-Master führt die Konten kleiner Master und deren Tokens. Ein kleiner Master tritt mit einem Einmal-Token bei (`swarmblockctl community join --token-file`).

Konten können sich auch am **Zugangsportal** anmelden, einem eigenen öffentlichen HTTPS-Listener (`[access.portal]`). Die Seiten werden serverseitig erzeugt, brauchen kein JavaScript und senden eine strikte Content-Security-Policy. Es gibt zwei Anmeldewege:

- **E-Mail-Link**: Der Benutzer gibt eine Adresse ein, und der Master sendet einen Anmeldelink per SMTP. Der Link ist `link_ttl` gültig (Standard 15 Minuten; erlaubt sind 1 Minute bis 24 Stunden). Nach dem Klick erhält der Browser ein Sitzungs-Cookie (`__Host-swb_portal`). Der Master speichert einen Hash der kanonischen Adresse für Anmeldung, Eindeutigkeit und Sperren. Die Adresse selbst wird verschlüsselt gespeichert und nur für Benachrichtigungen genutzt. Die Zahl offener Links je Adresse ist begrenzt (`link_address_per_hour`).
- **OIDC-Login**: Das Portal leitet zu einem konfigurierten Anbieter weiter (`[access.portal.oidc]`). Der Master prüft die Antwort des Anbieters und ordnet das Konto über die E-Mail-Adresse und über die OIDC-Identität zu. `allowed_email_domains` begrenzt, welche E-Mail-Domänen sich anmelden dürfen. Der OIDC-Zustand liegt im Cookie `__Host-swb_oidc`. Die Regeln für die Verbindung zum Anbieter stehen in [SETUP.md](SETUP.md), Abschnitt 11a.

**Konten und Tokens**: Kontoinhaber verwalten das eigene Konto im Portal (nur Selbstbedienung). Master-weite Admins können Zugangs-Tokens ausstellen und ungültig machen sowie Konten sperren oder entfernen (`access/accounts.rs`).

**Sperren**: Ein Admin sperrt eine Anmelde-Identität (E-Mail-Adresse oder OIDC-Identität). Eine gesperrte Identität kann sich nicht anmelden. Jeder Versuch wird protokolliert (`access.portal_banned_attempt`, höchstens einmal je Zeitraum). Wer sich mit einer gesperrten Identität erneut registrieren will, braucht die Freigabe eines master-weiten Admins (`approve_banned`). Ein Admin hebt eine Sperre mit `POST /api/v1/access/bans/unban` auf.

**Wartezeit**: Nach dem Löschen eines Kontos kann dieselbe Adresse für `reregister_cooldown` (Standard 7 Tage) nicht erneut registriert werden. Während der Wartezeit wird die Registrierung abgelehnt.
