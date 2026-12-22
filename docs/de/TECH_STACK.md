[English](../en/TECH_STACK.md) | Deutsch

# swarmblock – Tech Stack und Architektur

Status: Konzept / Zielbild; Implementierungsstand siehe [STATUS.md](STATUS.md). Sprache der Implementierung: Rust. Lizenz: Dual-Lizenz Apache-2.0 / MIT.
Entscheidungen: siehe Abschnitt 8 (Stand 2026-12-18). Crate-Versionen sind nicht festgelegt; die genannten Rust-Crates wurden am 2026-12-18 gegen die crates.io-API, die npm-Pakete des Webpanels gegen die npm-Registry auf Existenz geprüft (siehe Abschnitt 10).

Umfang der ersten Version: Client, Master (Small und Large), Peering, Community-Master, Remote-Bouncer und Webpanel.

---

## 1. Architekturübersicht

### 1.1 Begriffe

| Begriff | Bedeutung |
|---|---|
| **Client** (`swarmblockd`) | Daemon auf einem Host (nur Linux). Liest Logs, erzeugt Signale, sperrt bei eindeutigen lokalen Angriffen sofort lokal (kurze TTL, nur auf sich selbst) und setzt Blocklisten lokal durch (nftables, iptables/ipset, ufw). |
| **Zone** | Logische Gruppe von Clients eines Masters (z. B. pro Kunde/Standort) mit eigener Policy, eigenem Quorum und eigener Allowlist. Ein Master verwaltet eine oder mehrere Zonen (Standard: eine). Einheit für Diversitäts- und Schwellwertlogik. |
| **Master** (`swarmblock-master`) | Nimmt Signale seiner Zonen an, bewertet sie, erzeugt Entscheidungen (Decisions) und verteilt sie an die Clients der jeweiligen Zone und an Peers. |
| **Peer** | Anderer Master, mit dem ein bilaterales Vertrauensverhältnis besteht (gegenseitiges Pinning von Zertifikat und hybridem Schlüssel, 5.11). |
| **Community-Master** | Master mit globaler Rolle: aggregiert Signale vieler Sub-Master und verteilt eine Konsens-Blockliste (als Vorschläge) nach unten. Technisch dasselbe Binary mit anderer Rolle/Policy. Föderiert: mehrere gleichwertige Community-Master verschiedener Betreiber peeren einander; es gibt keinen zentralen Betreiber. |
| **Sub-Master** | Normaler Master, der an einen Community-Master angebunden ist. |
| **Access-Master** | Verbürgter Sub-Master (gleiches Binary) mit eingeschalteter Rolle `access`, der Signale kleiner Setups (Master mit einem bis wenigen Hosts) aufnimmt, für Betreiber ohne eigenen Community-Master bzw. ohne eigene Community-Mitgliedschaft. Kleine Setups registrieren sich per Self-Service mit Login (ein Account = eine Betreiberidentität, `account_id`) und werden dort wie Clients einer Zone behandelt; gegenüber der Community meldet der Access-Master erst nach eigenem Diversitäts-Quorum mit der `operator_id` seines Betreibers (keine zusätzliche Stimme; 2.12, 5.4, 5.8). Jeder verbürgte Community-Teilnehmer kann zusätzlich einen anbieten. |
| **Remote-Bouncer** (`swarmblock-bouncer`) | Eigenes Binary (gleiche Rust-Codebasis), das Appliances, WAFs und Proxys über deren jeweilige API mit der Blockliste versorgt. Liest nur vom Master (eigene mTLS-Identität mit Rolle `bouncer`) und kann keine Signale senden. |
| **Bouncer-Agent** | Kleiner, nur lesender Hilfsdienst auf Zielhosts ohne Remote-API (BSD pf, Windows-Firewall). Holt die Blockliste per Pull vom Remote-Bouncer und setzt sie lokal (2.10). Einziges Binary für FreeBSD und Windows; der Client-Daemon bleibt Linux-only. |
| **Sende-/Empfangsmodus** | Pro Peer- und Community-Verbindung getrennt einstellbar: Senden (`send_enabled`) ja/nein; Empfangen (`receive_mode`) als `apply`, `observe` oder `none` (5.7, 6.4). „Share-only" (eigene Blocks beisteuern, fremde Listen nicht anwenden) ist nur eine Voreinstellung: Senden = ja, Empfangen = `none` oder `observe`. Nicht zu verwechseln mit `action = observe` (Canary, 6.2). |
| **Dry-Run** | Read-only-Modus für Einführung und Test, einstellbar pro Client bzw. Bouncer (`dry_run`, lokal oder am Master gesetzt; der Master-Schalter je Bouncer nur für am Master registrierte Remote-Bouncer), pro Zone und pro Master (wirkt auf alle Zonen, Clients und Bouncer dieses Masters); wirksam ist die Oder-Verknüpfung dieser vier Quellen. Optional befristbar, optional mit Höchstdauer ohne Verlängerung. Auswertung, Signale, Decisions und Verteilung laufen normal; es werden keine neuen Sperren gesetzt (Entfernungen laufen weiter, bestehende Sperren laufen per TTL aus), Sperren werden nur als „würde sperren“ protokolliert (5.5). |
| **Webpanel** (optional) | Separates React-Frontend (statische Dateien) zur Verwaltung und für Statistiken. Spricht ausschließlich mit der REST-Admin-API des Masters; der Master funktioniert vollständig ohne Panel. |

### 1.2 Hierarchie

```
                        +---------------------------+
                        |   Community-Master (n)    |   <- föderiert: gleichwertige
                        |   (Rolle: community)      |      Community-Master peeren sich
                        +------+------------+-------+
              Signale hoch ^    | Konsens-   ^  ^  Signale hoch
              (signiert)   |    v Vorschläge |  |
                   +-------+----+--+      +--+--+--------+
                   |  Master A     |<---->|  Master B    |   <- Peer-Austausch (mTLS, gRPC)
                   |  (Sub-Master) | Peer |  (Sub-Master)|      signiert, gewichtet
                   +--+---+----+---+      +----+---------+
 +-----------+ REST   |   |    |  Blocklist     ^
 | Webpanel  |--------+   |    |  (nur lesen)   |
 | (optional)|            |    v                |
 +-----------+            |  +-----------+      |
                          |  | Remote-   |--> OPNsense / pfSense / WAF / Proxy
         Signale hoch ^   |  | Bouncer   |      (über deren API)
         (Push)       |   |  +-----------+      |
              +-------+--+ +--+-------+    +----+-----+
              | Client 1 | | Client N |    | Client X |
              +----------+ +----------+    +----------+
              \_______ Zone A _______/     \__ Zone B __/
                 (ein Master kann mehrere Zonen verwalten)
```

Kleine Setups nehmen alternativ über einen Access-Master teil (Self-Service, keine eigene Community-Mitgliedschaft):

```
 +-----------------+  Signale hoch (signiert)   +----------------------+
 | Kleiner Master  |--------------------------->|  Access-Master       |
 | (1 bis wenige   |<---------------------------|  (Sub-Master mit     |
 |  Hosts)         |  Vorschläge (receive_mode) |   Rolle: access)     |
 +-----------------+                            +----------+-----------+
                                                           |  eigenes Quorum, dann Meldung
                                                           v  mit eigener operator_id
                                                 Community-Master (wie jeder Sub-Master)
```

### 1.3 Datenflüsse

| Fluss | Richtung | Transport | Inhalt |
|---|---|---|---|
| Signal-Push | Client → Master | gRPC unary/client-streaming, mTLS | signierte, gebatchte Signale (Beobachtungen aus Logs) |
| Blocklist-Pull/Stream | Master → Client | gRPC server-streaming, mTLS | Snapshot + Deltas (add/remove) mit monotonem Versions-Cursor (pro Zone) |
| Blocklist-Bezug Remote-Bouncer | Remote-Bouncer ← Master | gRPC server-streaming, mTLS (eigene Identität, Rolle `bouncer`, nur lesend) | Snapshot + Deltas der Zone; der Bouncer überträgt sie über die jeweilige API auf das Zielsystem |
| Peer-Austausch | Master ↔ Master | gRPC bidirektional/streaming, mTLS (gepinnte Zertifikate, X25519MLKEM768, hybride Kanalbindung) + hybride Signaturen (Ed25519 + ML-DSA-65) | aggregierte Signale/Decisions mit Herkunftsnachweis (Datenumfang: Abschnitt 5.10). Je Peer getrennt: Senden nur bei `send_enabled`; eingehende Decisions nach `receive_mode` (`apply`: Eingabe für die eigene Bewertung, `observe`: nur gespeichert/sichtbar, `none`: nicht abonniert; 5.7) |
| Community-Upstream | Sub-Master → Community | wie Peer-Austausch | IP, Szenario, Zeit, Aggregat-Evidenz; Absender nur als Master-/`operator_id`-Schlüssel (Abschnitt 5.10). Nur bei `send_enabled = true` der Verbindung; unabhängig vom `receive_mode` |
| Small-Setup-Upstream | Kleiner Master → Access-Master | wie Peer-Austausch (mTLS, X25519MLKEM768, hybride Kanalbindung, hybride Signaturen) | Signale/Aggregate des kleinen Masters; der Access-Master behandelt ihn wie einen Client einer Zone (2.12). Nur bei `send_enabled = true`; Datenumfang wie 5.10 |
| Small-Setup-Downstream | Access-Master → Kleiner Master | gRPC server-streaming | Vom Access-Master durchgereichte Community-Vorschläge (nur Vorschläge) samt unverändert durchgereichtem, hybrid signiertem Schlüsselverzeichnis des Community-Masters; der kleine Master prüft sie selbst gegen Verzeichnis und Origin-Signaturen (2.12, 5.2). Wird nur bei `receive_mode` `apply` oder `observe` abonniert; bei `none` entfällt er |
| Community-Downstream | Community → Sub-Master | gRPC server-streaming | Konsens-Decisions (ausschließlich Vorschläge, kein Zwang). Wird nur bei `receive_mode` `apply` oder `observe` abonniert; bei `none` entfällt der Downstream (Senden bleibt davon unberührt) |
| Blocklist-Pull (Bouncer-Agent, Reverse-Proxys) | Bouncer-Agent / Reverse-Proxy ← Remote-Bouncer | HTTPS (nur lesend), authentifiziert (2.10) | Aktuelle Blockliste der Zone für Ziele ohne Remote-API; Snapshots/Deltas unverändert mit der hybriden Master-Signatur (Abschnitt 3), die Bouncer-Agent und Proxy-Plugins selbst prüfen; im Dry-Run des Remote-Bouncers liefert der Endpunkt keine neuen Sperreinträge (2.10) |
| Admin | Operator → Master | REST (HTTPS) + OpenAPI | Allowlists, Overrides, Policies, Zonen, Peers, Client-Freigabe, Statistik, Status |
| Webpanel → Master (REST) | Webpanel (Browser) → Master | REST (HTTPS), dieselbe Admin-API wie CLI/curl; bevorzugt gleiche Origin über Reverse-Proxy | Verwaltung und Statistik; serverseitig aggregierte Daten, Rechte nach Rolle (Abschnitt 5.9) |
| Access-Portal | Browser (öffentlich, unauthentifiziert bis Login) → Access-Master | HTTPS, eigener Listener, nur bei Rolle `access`; getrennt von Admin-API und Datenpfad | Registrierung (OIDC-Login oder E-Mail-Bestätigung), Login, Ausgabe des Enrollment-Tokens, Self-Service des eigenen Accounts (Schlüssel einsehen/widerrufen, Tokens invalidieren, Account löschen); keine Admin-Funktionen (2.12) |

Alle mTLS-Strecken dieser Tabelle laufen ausschließlich mit der hybriden Schlüsselaustauschgruppe X25519MLKEM768 und einer hybriden Kanalbindung (Abschnitt 5.11); „signiert“ bedeutet überall hybrid (Ed25519 + ML-DSA-65, beide Teilsignaturen müssen gültig sein).

Grundprinzipien:
1. **Clients melden Beobachtungen, keine Urteile – über Zone und Peers entscheidet der Master.** Einzige Ausnahme ist die lokale Sofortsperre: Bei eindeutigen lokalen Angriffen (Szenario-gesteuert) sperrt der Client sofort mit kurzer TTL, nur auf sich selbst, und meldet parallel an den Master; „eindeutig“ ist in 5.5 definiert. Lokale Sperren werden nie direkt an andere Clients oder Peers weitergegeben. Never-Block-Menge und Allowlist gelten auch für lokale Sperren.
2. **Jede Ebene entscheidet selbst** (lokale Entscheidungshoheit): Fremde Decisions sind Eingaben, keine Befehle.
3. **Kein Single Point of Trust:** Signale sind (hybrid) signiert und tragen ihre Herkunftskette.
4. **Post-Quanten-hybrid:** Schlüsselaustausch (X25519MLKEM768), Kanalbindung und alle Signaturen auf Anwendungsebene (Ed25519 + ML-DSA-65) sind hybrid; ein Angreifer muss jeweils klassisches und Post-Quanten-Verfahren brechen. Eigene Pfade strikt ohne klassischen Fallback (Details und Grenzen: 5.11). Einzige Ausnahme: Am Pull-Endpunkt authentifizieren sich Reverse-Proxys/Provider per Token ohne hybride Kanalbindung (kein registrierter hybrider Schlüssel); der PQ-Schlüsselaustausch X25519MLKEM768 bleibt dort Pflicht, die Listenintegrität sichert die Master-Signatur (5.11).

---

## 2. Tech Stack je Komponente

### 2.1 Gemeinsame Crates (Workspace `swarmblock-*`)

| Zweck | Crate / Technologie | Begründung |
|---|---|---|
| Async-Runtime | `tokio` | De-facto-Standard; von tonic/axum/sqlx vorausgesetzt. |
| Serialisierung (Config, Admin-API) | `serde`, `serde_json`, `toml` | Standard, breite Ökosystem-Unterstützung. |
| Wire-Format | `prost` (Protobuf) | Kompakt, versionierbar (additive Felder), passend zu gRPC. |
| Fehler | `thiserror` (Libs), `anyhow` (Binaries) | Konvention. |
| IP/CIDR-Typen | `ipnet` (+ `std::net`) | Etabliert, Präfix-Operationen, Aggregation (`IpNet::aggregate`). |
| IP-Mengen/Radix | `iprange` | Effiziente Allowlist-/Blocklist-Mengen mit Präfix-Merging. |
| Krypto (TLS-Provider, Schlüsselaustausch, Signaturen) | `aws-lc-rs` (ML-KEM für X25519MLKEM768, ML-DSA-65, Ed25519) | Eine Bibliothek für alles; hybride Signaturen (Ed25519 + ML-DSA-65, beide müssen verifizieren) für Signal-/Decision-/Hop-Signaturen. ML-DSA-65 über das stabile Modul `aws_lc_rs::signature` (ab `aws-lc-rs` 1.20 geprüft); kein `unstable`-Feature nötig. Version pinnen und bei Updates prüfen. Bringt eine C/ASM-Abhängigkeit mit (2.8). |
| Hashing | `blake3` (256 Bit) | Schnell, für Dedup-Keys, Merkle-/Cursor-Prüfsummen. |
| TLS | `rustls` 0.23 mit Provider `aws-lc-rs` (+ `rustls-pki-types` inkl. PEM-Parsing) | mTLS-fähig, nur TLS 1.3, einzige Key-Exchange-Gruppe X25519MLKEM768 (5.11). Die TLS-Schicht selbst ist memory-safe Rust, der Krypto-Provider `aws-lc-rs` ist jedoch eine C/ASM-Abhängigkeit (2.8). `rustls-pemfile` wird nicht verwendet (Funktion in `rustls-pki-types` aufgegangen). |
| Config | `figment` (TOML + Env-Override) | Layering Datei/Env, passend für Container. |
| CLI | `clap` (derive) | Standard. |
| Async-Traits (dyn-fähig) | `async-trait` | Für `dyn DecisionStore`/`dyn DecisionBus`; native async fn in Traits sind nicht dyn-kompatibel. |
| Zeit | `time` | TTLs, Fenster, Decay. |
| Logging | `tracing`, `tracing-subscriber` | Strukturiert, async-tauglich. |
| Lock-freie Konfig-Swaps | `arc-swap` | Hot-Reload von Allowlists/Policies ohne Locks im Hot Path. |

Gemeinsame Crates im Workspace (interne Aufteilung):

| Workspace-Crate | Inhalt |
|---|---|
| `swarmblock-proto` | `.proto`-Dateien, generierter Code (tonic-build/prost-build) |
| `swarmblock-core` | Datenmodell, Signaturen, Scoring-Primitive, Allowlist-Logik |
| `swarmblock-client` | Daemon-Logik |
| `swarmblock-master` | Master-Logik inkl. Storage-/Bus-Traits und Implementierungen (feature-gated) |
| `swarmblock-cli` | Verwaltungs-CLI (`swarmblockctl`) |
| `swarmblock-bouncer` | Remote-Bouncer (eigenes Binary, nutzt `swarmblock-core`/`swarmblock-proto`) |

Das Webpanel ist ein eigenes Frontend-Projekt (React/TypeScript) und nicht Teil des Cargo-Workspace (siehe 2.11).

### 2.2 Client-Daemon

| Aufgabe | Crate / Technologie | Begründung |
|---|---|---|
| Plattform | Der Client-Daemon läuft nur auf Linux. Appliances, WAFs und Proxys bedient der Remote-Bouncer (2.10); für FreeBSD und Windows existiert ausschließlich der Bouncer-Agent (2.10). | Lokale Durchsetzung beschränkt sich auf nftables, iptables/ipset und ufw. |
| Log-Tailing (Dateien) | `notify` (inotify) + eigener Offset-Tracker (Rotation, Truncate, Offset-Persistenz) | `notify` ist etabliert; der eigene Tracker behält Offsets über Rotation und Neustarts. |
| Journald-Quelle | Subprozess `journalctl -o json --follow` | Viele Dienste loggen nur ins Journal; der Subprozess wird ohne Shell mit festen Argumenten gestartet. |
| Container-Logs | Docker: `bollard` nur in einem eigenen, minimal berechtigten Log-Leseprozess mit Socket-Zugriff, der ausschließlich Log-Streams über lokale IPC an den Parser weiterreicht (alternativ: Lesen der Log-Dateien des Docker-Log-Treibers mit Rechteprüfung); der unprivilegierte Parser hat keinen Docker-Socket-Zugriff. Kubernetes: `kube` mit eigenem ServiceAccount und minimalem RBAC (nur `get`/`list`/`watch` auf `pods` und `pods/log` in den konfigurierten Namespaces). | Logs aus Containern/Pods als Quelle. Der Docker-Socket ist root-äquivalent und darf nicht im Parser-Prozess liegen (Privilegientrennung, siehe unten). |
| Syslog-Empfang | Nur TCP von konfigurierten Absender-IPs (Allowlist); empfohlen: TLS (RFC 5425) mit Client-Zertifikat des Absenders; Parsing mit `syslog_loose`. Ohne TLS gilt Syslog als Quelle mit reduziertem Vertrauen: keine lokale Sofortsperre, Signale nur mit reduziertem Gewicht (konfigurierbar). Ingest-Rate-Limit pro Absender. | UDP-Syslog wird nicht unterstützt (Quell-IPs fälschbar, siehe 5.1). Nachrichten von nicht gelisteten Absendern werden verworfen. Die IP-Allowlist über TCP authentifiziert bei Netznähe (ARP-Spoofing, Relays) nicht sicher. |
| Parsing | `regex` + eigene Szenario-Definitionen (YAML/TOML) via `serde` | Szenarien als Daten, nicht als Code; `regex` ist linear-zeitig (kein ReDoS). Szenarien werden vor dem Laden gegen eine hybride Signatur (Ed25519 + ML-DSA-65) mit gepinntem hybridem Schlüssel geprüft (unabhängig vom Verteilweg); Größenlimit für kompilierte Regex via `regex::RegexBuilder::size_limit` (verhindert übergroße Automaten beim Kompilieren). |
| Event-Fenster/Leaky-Bucket | `governor` (GCRA) bzw. eigene Sliding-Window-Struktur | Pro-IP-Zähler mit Ablauf; `governor` ist bewährt. |
| In-Memory-Caches | `moka` | TTL/TinyLFU-Cache für Dedup und Allowlist-Treffer. |
| Durchsetzung (Enforcer) | Trait `Enforcer` mit Implementierungen für nftables, iptables/ipset (Legacy) und ufw. nftables: `rustables` (netlink, native Rust) mit Fallback `nftables`-Crate (JSON über `nft`-Binary). iptables/ipset und ufw: Aufruf der jeweiligen Binaries ohne Shell. Decisions werden vor dem Durchsetzen als typisierte `IpNet`-Werte geparst; an Binaries werden keine unvalidierten Strings übergeben. | Sets mit Timeouts und Intervallen in nftables sind für große Listen effizient. Eingebauter Enforcer statt separater Prozesse auf dem Host. Auf Hosts mit Docker setzt der Enforcer Sperren zusätzlich in `DOCKER-USER` (iptables) bzw. im entsprechenden nftables-Forward-Hook, damit veröffentlichte Container-Ports erfasst werden (deren Verkehr läuft über `FORWARD`, nicht über `INPUT`). Die Regeln betreffen nur eingehende Verbindungen (eingehend zum Host und zu veröffentlichten Container-Ports); der Kanal zum Master bleibt immer offen (Never-Block-Menge wird vor der Blocklist ausgewertet). Wo das Backend keine native TTL kennt, entfernt der Enforcer Einträge selbst bei Ablauf. |
| Lokale Sofortsperre | Bei eindeutigen lokalen Angriffen (Definition: 5.5) sperrt der Client sofort über den `Enforcer` mit kurzer TTL und meldet parallel das Signal an den Master. Die Sperre gilt nur auf diesem Host und wird nie an andere Clients/Peers weitergegeben. Never-Block-Menge und Allowlist werden auch hier angewendet; Allow-Overrides des Masters und Allowlist-Änderungen entfernen bestehende lokale Sofortsperren sofort. | Schutz ohne Wartezeit auf das Master-Quorum, ohne die Entscheidungshoheit des Masters für Zone und Peers zu berühren. |
| Dry-Run | Ist Dry-Run lokal am Client, per Master für diesen Client, für die Zone des Clients oder global am Master gesetzt (wirksam ist die Oder-Verknüpfung aus allen vieren), setzt der Enforcer keine neuen Sperren, auch keine lokalen Sofortsperren; Entfernungen (Allow-Overrides, Allowlist-Änderungen, TTL-Ablauf) führt er weiterhin aus. Beim Eintritt in den Dry-Run bereits gesetzte Sperren bleiben bestehen und laufen per TTL aus. Signatur-, Zonen-, Versions- und `valid_until`-Prüfung, Never-Block-Menge, Allowlist, Präfix-Grenzen (2.2 Privilegientrennung) und Obergrenzen werden vollständig ausgewertet. Jede Sperre, die erfolgt wäre, und jeder abgelehnte Eintrag wird als „würde sperren“ bzw. „würde abgelehnt“ protokolliert (2.7). Beim Verlassen des Dry-Runs (auch durch Ablauf einer Befristung, s. u.) übernimmt der Enforcer den aktuellen, gültig signierten Snapshot als Initial-Abgleich: harte Obergrenzen und Präfix-/Überlappungsprüfungen gelten weiter, die Ratenbegrenzung (Privilegientrennung, Punkt 5) gilt für einen signierten Master-Snapshot beim Initial-Abgleich nicht (sie schützt vor einzelnen Eingaben des Parsers); Einträge über der Obergrenze werden nach der Verdrängungsregel (5.5) behandelt. Gleiches gilt für Neustart und Erstsynchronisation. Lokale Sofortsperren aus der Dry-Run-Zeit werden nicht nachträglich gesetzt. Der Master-Dry-Run-Zustand (global, für die Zone und für diesen Client) gilt nur, wenn er Teil der gültig hybrid signierten, an die `client_id` gebundenen Steuerinformation bzw. Blocklisten-Daten ist (Abschnitt 3); unsignierte oder ungültige Angaben werden ignoriert, der Client bleibt im zuletzt gültigen Zustand. Der lokale Client-Schalter `dry_run` ist Konfiguration, die nur root bzw. der privilegierte Enforcer-Prozess ändern kann (nicht der unprivilegierte Parser/Netzwerkprozess); jede Änderung, lokal oder per Master, wird geloggt. Die Quelle des wirksamen Dry-Runs (lokal / Master-Client-Schalter / Master-Zone / Master-global) wird im Status angezeigt. Befristung: Beim Einschalten kann ein Ablaufzeitpunkt gesetzt werden (lokal oder Teil der signierten Steuerinformation); ohne Frist gilt der Dry-Run unbegrenzt mit periodischem Alarm, optional begrenzt eine konfigurierbare Höchstdauer ohne Verlängerung (Standard: aus). Der Ablaufzeitpunkt wird nicht allein gegen die Wanduhr geprüft, sondern gegen eine monotone lokale Zeitquelle ab Empfang bzw. gegen die signierte Master-Zeit der Steuerinformation. Nach Ablauf der Frist wird wieder durchgesetzt (Initial-Abgleich wie beim Verlassen); ist dann kein gültiger aktueller Snapshot verfügbar (`valid_until` abgelaufen, Master nicht erreichbar), setzt der Enforcer den zuletzt gültig signierten Stand durch (nur Einträge mit noch nicht abgelaufener eigener TTL), bis ein neuer gültiger Snapshot eintrifft, und löst einen Alarm aus. Läuft dagegen nur `valid_until` der signierten Dry-Run-Information ab und ist der Master nicht erreichbar, bleibt der Client im Dry-Run (kein unkontrolliertes Scharfschalten) und löst einen Alarm aus (auch an master-weite `admin`/Betreiber, 2.7); nur die bewusst gesetzte Befristung bzw. Höchstdauer beendet den Dry-Run. Jeder Wechsel in den Dry-Run erzeugt zusätzlich zum Audit-Eintrag einen Alarm und eine Metrik; solange der Dry-Run aktiv ist, wird der Alarm periodisch wiederholt (2.7). | Probleme bei der Einführung (falsche Treffer, Allowlist-Lücken, zu breite Präfixe) werden sichtbar, ohne Verbindungen zu blockieren. |
| Privilegientrennung | Parser/Netzwerk laufen als unprivilegierter Prozess; nur ein kleiner Enforcer-Prozess hält `CAP_NET_ADMIN` und nimmt über lokale IPC (Unix-Socket) ausschließlich typisierte IP/CIDR-Werte entgegen. Der Enforcer-Prozess hält Never-Block-Menge und Allowlist selbst und erzwingt unabhängig vom Aufrufer vor jedem Eintrag: (1) maximale Präfixbreite (Standard IPv4 /24, IPv6 /64, konfigurierbar enger, nie breiter als die Präfix-Aggregation in 5.5 erlaubt, ausgenommen manuelle Admin-Blocks: Die Ausnahme gilt nur für einen Eintrag mit `override_class = admin_wide` und `audit_id` (6.2), der Teil der hybrid signierten Master-Blocklistendaten ist; der Enforcer-Prozess prüft die Master-Signatur dieses Eintrags **selbst**, es gibt kein IPC-Flag, und der Parser reicht den signierten Eintrag nur unverändert durch. Absolute Untergrenze auch für Admin-Blocks: Standard IPv4 /16, IPv6 /32, konfigurierbar nur enger; breitere Werte inkl. `0.0.0.0/0`, `::/0` werden immer abgelehnt. Breite Blocks (breiter als /24 bzw. /64) erfordern eine TTL (Pflicht, mit konfigurierbarem Deckel) und zählen gegen eine konfigurierbare Obergrenze für die Anzahl breiter Blocks); (2) lokale Sofortsperren nur als Einzeladresse (IPv4 /32, IPv6 /128 bzw. /64 laut Szenario); (3) bei jedem Eintrag, der die Never-Block-Menge oder Allowlist **überlappt** (Überlappungsprüfung, nicht nur Gleichheit), schneidet der Enforcer die Lücke aus: Er zerlegt das Präfix und sperrt alle Teilpräfixe außer den geschützten Adressen; die Teilpräfixe zählen gegen die Obergrenzen (5.5, Punkt 5), und Zerlegungen/Ablehnungen werden als Metrik/Status an den Master gemeldet; (4) TTL-Deckel; (5) Raten- und Mengenbegrenzung pro Zeiteinheit (nicht für den Initial-Abgleich eines gültig signierten Master-Snapshots, siehe Dry-Run). | Fehler im Parser/Netzwerkcode führen nicht zu Root-Rechten; ein kompromittierter Parser kann weder formal gültige Breit-CIDRs (auch nicht durch Vortäuschen der Admin-Ausnahme) noch Netze mit Master-, Gateway- oder DNS-Adressen durchreichen. |
| API-Client | `tonic` (Channel) + `rustls` | mTLS (X25519MLKEM768, hybride Kanalbindung, 5.11), automatisches Reconnect, Streaming. Empfangene Snapshots/Deltas der Blockliste werden vor der Übergabe an den Enforcer gegen den gepinnten hybriden Master-Schlüssel geprüft (Signatur, Zone, Version, `valid_until`; Abschnitt 3, Signatur der Blockliste). |
| Lokaler Zustand | `sqlx` (SQLite) (Outbox + Blocklist-Cursor) | Signale überleben Neustarts/Master-Ausfälle (Outbox-Pattern). |
| Zertifikatsverwaltung | `rcgen` mit Backend `aws_lc_rs` (CSR/Key-Erzeugung, klassisches Ed25519-Zertifikat), Erzeugung des hybriden Schlüsselpaars (Ed25519 + ML-DSA-65) mit `aws-lc-rs`, Enrollment-Token-Flow | Schlüssel entstehen auf dem Client und verlassen ihn nie; der hybride Public Key wird beim Enrollment registriert (5.2). Der hybride Master-Schlüssel wird anhand des Fingerprints aus dem Enrollment-Token gepinnt, Rotation nur per Key-Rollover (5.2). |
| Selbstschutz | Automatisch abgeleitete „Never-Block"-Menge über `if-addrs` und Systemkonfiguration: eigene Interface-IPs, Default-Gateway, konfigurierte DNS-Resolver, Endpunkte des eigenen Masters. Ableitung beim Start und bei Änderungen; wird beim Durchsetzen immer angewendet, unabhängig von empfangenen Decisions. | Client darf sich nie selbst, den eigenen Master oder kritische Netzwerkinfrastruktur sperren. |

### 2.3 Master

| Aufgabe | Crate / Technologie | Begründung |
|---|---|---|
| gRPC-Server (Client-/Bouncer-/Peer-API) | `tonic` | Streaming, Protobuf, mTLS, Interceptors für AuthN/Rate-Limit. |
| gRPC-Health | `tonic-health` | Standard-Health-Protokoll für Load Balancer/Kubernetes. |
| REST-Admin-API | `axum` (+ `tower`, `tower-http`) | Auf tokio/hyper aufbauend, gleiche Middleware-Schicht wie tonic (`tower`). |
| OpenAPI | `utoipa` | Generierte Admin-API-Dokumentation. |
| AuthN Admin (Menschen) | Lokale Benutzer (Passwort + TOTP) für kleine Setups; Passwörter mit `argon2` (Argon2id), TOTP mit `totp-rs`. Optional OIDC über `openidconnect` (Authorization Code + PKCE). Browser-Sessions über Cookies `HttpOnly`, `Secure`, `SameSite=Strict` plus CSRF-Schutz. | Details in 5.9. |
| AuthN Admin (CLI/Skripte) | API-Token (zufällige Tokens mit ≥ 256 Bit Zufall, gespeichert als `blake3`-Hash, konstantzeitiger Vergleich), an Rolle und Geltungsbereich gebunden, mit Ablaufdatum | CLI nutzt API-Tokens. |
| AuthZ Admin | Rollenmodell `viewer` / `operator` / `admin`, je Rolle an einen Geltungsbereich gebunden (eine Zone, z. B. `operator@zone-a`, oder master-weit); serverseitige Prüfung in jedem Endpunkt, Statistik-Endpunkte filtern nach Geltungsbereich | Details in 5.9. |
| Zonenverwaltung | Ein Master verwaltet mehrere Zonen; Policy, Quorum und Allowlist je Zone; Standard: eine Zone. | Mandantentrennung (z. B. pro Kunde/Standort). |
| Client-Freigabe | Neue Clients sind nach dem Enrollment `pending`; Freigabe (`active`), Sperre (`suspended`) und Entfernung durch `operator`/`admin` der jeweiligen Zone (oder master-weit) über CLI, REST-API oder Webpanel. | Siehe 5.2. |
| Dry-Run | Schalter `dry_run` pro Master (gilt für alle Zonen, Clients und Bouncer dieses Masters), pro Zone und pro Client bzw. Bouncer; Client-/Bouncer-Schalter (Bouncer nur für am Master registrierte Remote-Bouncer; Bouncer-Agents und Pull-Konsumenten haben keinen Master-Schalter) und Zonen-Schalter sind am Master durch einen berechtigten `admin` (Zonen-Schalter: `admin` der Zone bzw. master-weit) setzbar (zusätzlich zum lokalen Schalter am Host, 2.2, 2.10). Beim Einschalten kann ein Ablaufzeitpunkt gesetzt werden (Teil der signierten Steuerinformation, geprüft gegen monotone Zeit bzw. signierte Master-Zeit, 2.2); ohne Frist unbegrenzt, optional mit konfigurierbarer Höchstdauer ohne Verlängerung (Standard: aus). Bewertung, Decisions und Verteilung an Clients (und Peers/Community nach `send_enabled`) laufen unverändert; der Master teilt den globalen Zustand, den Zonen-Schalter und den Client-/Bouncer-Schalter den Clients und registrierten Remote-Bouncern nur als hybrid signierte, an die `client_id` bzw. Bouncer-ID gebundene Steuerinformation mit (gleiche Signatur, `version`, `valid_until`, Rollback-Schutz; Abschnitt 3), damit sie keine neuen Sperren setzen (2.2, 2.10). Signale und Decisions aus Dry-Run-Setups werden normal an Peers/Community weitergegeben und zählen voll; Dry-Run betrifft nur die lokale Durchsetzung. Wechsel in bzw. aus dem Dry-Run nur durch `admin`, im Audit-Log protokolliert; jeder Wechsel in den Dry-Run löst zusätzlich Alarm und Metrik aus, bei aktivem Dry-Run wird der Alarm periodisch wiederholt, jeweils auch an master-weite `admin`/Betreiber (2.7, 5.9); Status je Client/Master in CLI, REST-API, Webpanel und Metriken dauerhaft sichtbar (5.9). | Einführung ohne Eingriffsrisiko; die Oder-Verknüpfung verhindert, dass ein Client oder Bouncer trotz Master- oder Zonen-Dry-Run scharf läuft. |
| Statistik | Serverseitige Aggregation (periodisch verdichtete Tabellen) zu IPs (Top-IPs, Verlauf, Szenarien, aktive Decisions) und Quellen (pro Client, Zone, Peer, Community-Quelle); Bereitstellung über REST-Statistik-Endpunkte. | Aggregation nicht im Browser; Webpanel und CLI nutzen dieselben Endpunkte. |
| Rate-Limiting | `governor` (keyed, pro Client-ID/Peer-ID/IP) | Verhindert Flooding durch kompromittierte/bösartige Teilnehmer. |
| Scoring-Engine | eigener Code in `swarmblock-core` | Domänenspezifisch, siehe Abschnitt 5. |
| Hot-Path-Caches | `moka` | Allowlist-/Trust-Lookups, Decision-Cache. |
| Hintergrund-Jobs | `tokio` Tasks + `tokio-cron-scheduler` oder eigener Ticker | Decay, TTL-Expiry, Kompaktierung. |
| Zertifikate | Eigene interne CA pro Master (`rcgen`) für dessen Clients und Bouncer; Rotation über Enrollment-API. Zertifikate bleiben klassisch (Ed25519, `rcgen`), da kein Rust-Crate hybride X.509-Zertifikate unterstützt; die PQ-Absicherung der Authentifizierung leistet die hybride Kanalbindung (5.11). Master-zu-Master per gepinntem Zertifikat und gepinntem hybridem Schlüssel (Peer-Pinning); keine gemeinsame Root-CA. | Kurzlebige Client-Zertifikate (z. B. 24 h bis 7 d). Sofortiger Widerruf: Der Master führt eine Sperrliste (Zertifikats-Seriennummern und hybride Public Keys (Ed25519 + ML-DSA-65) gesperrter oder entfernter Clients/Bouncer/Peers sowie widerrufene Pull-Tokens als Token-Hashes), die bei jedem Verbindungsaufbau und jeder Signaturprüfung geprüft wird; bei Widerruf oder Status `suspended` beendet der Master laufende Streams des Betroffenen aktiv, nicht erst beim nächsten Verbindungsaufbau; Widerruf wird an Peers als hybrid signierte Nachricht propagiert; die Sperrliste wird zusätzlich an den Remote-Bouncer verteilt, der an seinem Pull-Endpunkt die Pull-Tokens prüft (2.10). Nicht-Erneuerung bleibt als zusätzlicher Mechanismus. Erneuerung: `ClientService.Renew` auf dem Strict-mTLS-Listener (Identität aus dem noch gültigen Zertifikat, neuer TLS-Schlüssel, Proof mit hybridem Schlüssel und TLS-Exporter, Kontext `swarmblock-renew-v1`); das Master-Serverzertifikat wird vor Ablauf automatisch mit derselben CA neu ausgestellt und ohne Neustart nachgeladen; die CA (10 Jahre) wird überwacht, ihre Rotation ist nicht automatisiert. |
| ASN-Zuordnung (Diversität, Trust) | `maxminddb` (GeoLite2-ASN-Datenbank) | Auf jedem Master für die Subnetz-/ASN-Prüfung von Client-Bestätigungen (5.4) und für den ASN-Bonus (5.8); gleiche Crate, Details und Lizenz-/Update-Hinweise in 2.4. |
| CA- und Signaturschlüssel | CA-Schlüssel und Master-Signaturschlüssel liegen getrennt vom TLS-Schlüssel des Servers hinter einem abstrakten Schlüsselspeicher (Trait `KeyStore`, Entscheidung Nr. 25). Standard: verschlüsselte Datei (256-Bit-symmetrische Verschlüsselung, PQ-ausreichend) mit strikten Dateirechten (Small-Setup); die Master-Signaturidentität ist ein hybrides Schlüsselpaar (Ed25519 + ML-DSA-65); optional Anbindung an einen Secret-Manager bzw. PKCS#11 (HSM/TPM) für Large-/Community-Betrieb, PKCS#11 über `cryptoki`. Dokumentiertes Rotationsverfahren. | Kompromittierung des Server-TLS-Schlüssels darf nicht zur Kompromittierung der CA oder der Signaturidentität führen. |

### 2.4 Community-Master

Gleiches Binary und gleiche Crates wie der Master. Der Betrieb ist föderiert: mehrere gleichwertige Community-Master verschiedener Betreiber peeren einander, es gibt keinen zentralen Betreiber. Zusätzlich:

| Aufgabe | Crate / Technologie | Begründung |
|---|---|---|
| Konsens-/Quorum-Logik | eigener Code (Zähler pro IP über unabhängige Sub-Master/ASN) | Kein verteilter Konsens-Algorithmus nötig; es ist Aggregation, keine Zustandsreplikation. |
| ASN-/Geo-Zuordnung (Unabhängigkeit) | `maxminddb` (GeoLite2-ASN-Datenbank) | Zusatzsignal für Diversität (Bestätigungen aus verschiedenen ASNs erhöhen das Gewicht, pro Stimme gedeckelt, konfigurierbar; ASNs zählen nur, wenn der Empfänger sie selbst aus der Verbindungs-IP bzw. verifizierten Origin-Daten ableitet, nie aus Selbstauskunft), **kein** Pflicht- und nicht alleiniges Unabhängigkeitskriterium (ASNs sind per Cloud-VM leicht zu streuen; maßgeblich ist `operator_id`). Lizenzbedingungen der DB beachten. Datenbank-Updates nur mit Prüfsummen-Prüfung (Download best effort, 5.11); Lizenzschlüssel als Secret (nicht in Config-Dateien im Repo). |
| Mandanten-/Peer-Verwaltung | Tabelle `peers` mit Trust-Level | Aufnahme neuer Sub-Master auf Community-Ebene per Vouching durch einen bestehenden Teilnehmer und Freigabe durch den Community-Betreiber, der dem Peer die `operator_id` zuweist; Start mit niedrigem Trust. Kleine Setups ohne eigene Mitgliedschaft nehmen stattdessen über einen Access-Master teil (2.12). |
| Schlüsselverzeichnis | Hybrid signiertes Verzeichnis (Master-Signatur des Community-Masters) der hybriden Public Keys (Ed25519 + ML-DSA-65) aller aufgenommenen Sub-Master, inkl. `operator_id`, Status und Key-Rollover-Historie; Verteilung an Sub-Master und Peers. Origin-Signaturen nicht benachbarter Master werden gegen dieses Verzeichnis geprüft (5.2); bei Föderation gilt das Verzeichnis des jeweils aufnehmenden Community-Masters, bezogen über die gepinnten Community-Peers. Kleine Master erhalten es unverändert über den Access-Master (2.12). Unbekannte Ursprünge werden verworfen. | Pinning ist nur bilateral; ohne Verzeichnis wäre der Schlüssel eines entfernten Ursprungs-Masters nicht prüfbar. |
| Veröffentlichung (optional) | statische, hybrid signierte Snapshots (Protobuf/JSON) über HTTP; Empfänger akzeptieren nur Snapshots mit `version` ≥ zuletzt akzeptierter Version und noch gültigem `valid_until` (Rollback-Schutz, Abschnitt 3) | Für Sub-Master mit eingeschränkter Konnektivität; Pull statt Stream. |

### 2.5 Persistenz

| Modus | Technologie | Begründung |
|---|---|---|
| Small | SQLite über `sqlx` (Feature `sqlite`), WAL-Modus | Eingebettet, null Betriebsaufwand, ein Binary. |
| Large | PostgreSQL über `sqlx` (Feature `postgres`) | Replikation, Partitionierung, Betriebserfahrung. |
| Migrationen | `sqlx migrate` (je Backend eigener Satz) | Eine Toolchain für beide Backends. |
| Zähler/Rate-Limits (Large) | Valkey über `redis` | Geteilte Zähler, Dedup-Sets und Rate-Limit-Zustand über Instanzen hinweg. |
| Statistik-Tabellen | Periodisch verdichtete Tabellen in SQLite/PostgreSQL | Grundlage der Statistik-Endpunkte (2.3). |
| Zeitreihen/Archiv | optional Partitionierung in PostgreSQL (nach Zeit) | Alte Signale werden verworfen/aggregiert, nicht ewig vorgehalten; Aufbewahrungsfristen konfigurierbar (5.10). |

Hinweis: `sqlx` nutzt zur Compile-Zeit geprüfte Queries pro Backend; für zwei Backends ist eine gemeinsame Query-Schicht (Trait) mit je einer Implementierung einfacher als ein ORM. Ein ORM wird bewusst nicht eingesetzt.

Hinweis PQ: `sqlx` (PostgreSQL) und `redis` (Valkey) binden clientseitig über `rustls` an und bieten nur X25519MLKEM768 an; PostgreSQL und Valkey müssen daher gegen OpenSSL ≥ 3.5 gebaut und mit X25519MLKEM768 konfiguriert sein (5.11).

### 2.6 Messaging (Fan-out)

| Modus | Technologie | Begründung |
|---|---|---|
| Small | In-Process (`tokio::sync::broadcast`) | Keine externe Abhängigkeit. |
| Large | NATS JetStream über `async-nats` | Persistente Streams mit Consumer-Cursors; natürliche Abbildung von „Delta ab Version X“. |

Beide Modi liegen hinter demselben `DecisionBus`-Trait. Valkey dient im Large-Setup ausschließlich als KV-Store (2.5), nicht als Bus.

Hinweis PQ: `async-nats` bindet über `rustls` an und bietet nur X25519MLKEM768 an; der NATS-Server muss mit Go ≥ 1.24 gebaut sein (5.11).

### 2.7 Observability

| Aufgabe | Crate / Technologie | Begründung |
|---|---|---|
| Logs | `tracing` + `tracing-subscriber` (JSON-Format) | Strukturierte Logs, Korrelation per Span. |
| Traces | `tracing-opentelemetry`, `opentelemetry`, `opentelemetry-otlp` | OTLP-Export, tonic-Interceptors propagieren Trace-Context. |
| Metriken | `metrics` + `metrics-exporter-prometheus` | Leichtgewichtig; `/metrics`-Endpoint auf eigenem Listener, standardmäßig nur Loopback/Management-Netz wie die Admin-API (Abschnitt 3), optional mit Authentifizierung (mTLS oder Token). Keine IP-Adressen als Metrik-Labels, nur Zähler je Client/Zone/Grund; Dry-Run-Status und Ablehnungszähler gehören nicht in ein offen erreichbares Netz. |
| Metrik/Alarm „Dry-Run aktiv“ | Metrik für den wirksamen Dry-Run-Status je Client, Bouncer, Zone und Master (dauerhaft, auch im Webpanel sichtbar) und Alarm bei jedem Wechsel in den Dry-Run (Client, Bouncer, Zone oder Master), zusätzlich zum Audit-Eintrag; solange ein Dry-Run aktiv ist, wird der Alarm periodisch wiederholt (Intervall konfigurierbar). Zusätzlicher Alarm, wenn `valid_until` der signierten Dry-Run-Information abläuft und der Master nicht erreichbar ist (Client/Bouncer bleibt im Dry-Run). Beide Alarme gehen immer auch an master-weite `admin`/Betreiber, nicht nur an die Zone (5.9); so bleibt ein Zonen-Dry-Run ohne Wissen der Betreiber nicht dauerhaft unbemerkt. | Unerwartetes stilles Abschalten der Durchsetzung fällt auch bei lang aktivem Dry-Run auf. |
| Metrik „würde sperren“ | Zähler `metrics` für Sperren, die im Dry-Run erfolgt wären, und für im Dry-Run abgelehnte Einträge (Never-Block, Allowlist, Präfix-Grenzen, Obergrenzen), je Client/Bouncer/Zone/Master; zusätzlich Log-Einträge (`tracing`) und Statistik im Webpanel (2.11). | Probleme bei der Einführung früh erkennen. |
| Metrik „Bouncer nicht synchron“ | Metrik und Alarm, wenn Remote-Bouncer oder Bouncer-Agent den Stand des Ziels nicht mit der aktuellen Blockliste abgleichen können oder abgelaufene Einträge nicht entfernt wurden (2.10); zusätzlich Alarm bei Überlauf der Zielgrenze. | Ausfall der Bereinigung in Zielen ohne native TTL früh erkennen. |
| Audit-Log | eigene Tabelle `audit_events` (append-only) | Nachvollziehbarkeit von Overrides, Allowlist-Änderungen, Peer-Änderungen. |
| Dashboards | Grafana (Konfiguration als Dateien im Repo) für Metriken | Standardwerkzeug; Statistiken zu IPs und Quellen liefert das optionale Webpanel (2.11). |

### 2.8 Deployment

| Aufgabe | Technologie | Begründung |
|---|---|---|
| Artefakte | statisch gelinkte Binaries (`x86_64`/`aarch64`-musl) via `cargo-zigbuild` oder `cross`; `aws-lc-rs` bringt eine C/ASM-Abhängigkeit mit (C-Compiler und CMake im Build), musl-Builds über `cargo-zigbuild` bleiben möglich | Ein Binary pro Rolle (Client, Master, Remote-Bouncer, Bouncer-Agent), einfache Installation. Der Bouncer-Agent wird zusätzlich für FreeBSD und Windows gebaut; er ist dort das einzige Binary (Client-Daemon und Master nur Linux bzw. Server-Plattformen wie bisher). |
| Signierte Releases und Updates | Release-Artefakte und Prüfsummen aller Plattformen sind signiert; Windows zusätzlich mit Code-Signatur des Binaries. Updates des Bouncer-Agents nur über signierte Pakete, die vor der Installation geprüft werden. Keine Festlegung auf konkrete Tools. | Der Bouncer-Agent läuft mit erhöhten Rechten auf dem Zielhost; manipulierte Binaries oder Updates dürfen nicht installierbar sein. |
| Container | OCI-Images (distroless/scratch), Build mit Docker/Podman | Standard. |
| Pakete | `.deb`/`.rpm` über `cargo-deb`, `cargo-generate-rpm`; systemd-Unit mit Hardening-Direktiven (`NoNewPrivileges`, `ProtectSystem=strict`, `CapabilityBoundingSet` auf das Nötige begrenzt, `SystemCallFilter`) | Client läuft meist auf Bare-Metal/VMs. Anforderung vom 2026-12-21: Der Client-Daemon muss als Paket installierbar sein. Die Pipeline läuft vorerst auf Woodpecker; GitHub Actions kann später folgen. |
| Cluster | Helm-Chart/Kustomize für Large-Setup | Master als Deployment (zustandslos), PostgreSQL/NATS extern oder per Operator. |
| Load Balancer | L4-LB mit TCP-Passthrough (Envoy, HAProxy, Cloud-NLB); L7 nur für die Admin-API zulässig | Für Client-, Bouncer- und Peer-Datenpfad ist **L4-Passthrough Pflicht**, damit das Client-Zertifikat am Master geprüft wird; TLS-Terminierung am LB wird für den Datenpfad nicht unterstützt. |
| Webpanel | Statische Dateien (Vite-Build), eigenes Deployment auf beliebigem Webserver/Reverse-Proxy | Bevorzugt gleiche Origin wie die Admin-API (2.11). |

### 2.9 Testing / CI

| Aufgabe | Technologie | Begründung |
|---|---|---|
| Unit/Integration | `cargo test`, `cargo nextest` | Standard bzw. schneller Runner. |
| Property-Tests | `proptest` | Scoring-Invarianten (Monotonie, Decay, Diversität), CIDR-Operationen. |
| Fuzzing | `cargo-fuzz` | Log-Parser und Protobuf-Eingaben. |
| Simulation | eigener Test-Harness: viele simulierte Clients/Master in-process (`tokio` mit `tokio::time::pause`) | Poisoning-/Sybil-Szenarien reproduzierbar testen. |
| Lasttests | `criterion` (Mikro), `ghz` (externes gRPC-Lasttool) bzw. eigener Lastgenerator für Stream-Fan-out | Signaldurchsatz und Stream-Fan-out messen. |
| DB-/Bus-Tests | `testcontainers` (PostgreSQL, NATS, Valkey) | Reale Backends in CI. |
| Frontend-Tests | `vitest` (Unit), Playwright `@playwright/test` (E2E) | Webpanel-Tests; Lint mit `eslint` (2.11). |
| Lint/Sicherheit | `clippy`, `rustfmt`, `cargo-deny` | Lizenz-/CVE-Prüfung der Abhängigkeiten (inklusive Advisories). |
| CI | Woodpecker für die Client-Pakete und die Container-Images (`.woodpecker/`); die übrigen Pipelines laufen noch auf GitHub Actions (`.github/workflows/`) | Entscheidung Nr. 18, ADR-0019. |

### 2.10 Remote-Bouncer

Eigenes Binary `swarmblock-bouncer` (gleiche Rust-Codebasis, Workspace-Crate `swarmblock-bouncer`).

| Aufgabe | Technologie | Begründung |
|---|---|---|
| Blocklist-Bezug | `tonic` (Subscribe-Stream wie beim Client), mTLS (X25519MLKEM768, hybride Kanalbindung, 5.11) mit eigener Identität, Rolle `bouncer` | Nur lesend; kann keine Signale senden; Zone per Enrollment-Token festgelegt. |
| Ziele mit Remote-API | OPNsense/pfSense (deren API), Cloudflare (Cloudflare-API), AWS WAF (AWS-API). | Der Remote-Bouncer versorgt das Ziel über dessen Schnittstelle. Es werden keine Crates für diese Ziele festgelegt. |
| Ziele ohne Remote-API (Pull) | Reverse-Proxys nginx, Traefik, Envoy: holen die Blockliste selbst vom Remote-Bouncer (per Plugin oder Datei-/HTTP-Provider). BSD pf und Windows-Firewall: ein kleiner, nur lesender Bouncer-Agent auf dem Zielhost holt die Liste vom Remote-Bouncer und setzt sie lokal (pf-Tabelle bzw. Windows-Firewall-Regel). Kein SSH-Push (Entscheidung Nr. 24). | Der Remote-Bouncer stellt dafür einen nur lesenden HTTPS-Endpunkt bereit. Der Bouncer-Agent ist das einzige Binary für FreeBSD und Windows. Reine Datei-/HTTP-Provider (z. B. nginx/Traefik) können die Signatur nicht prüfen und werten keinen mitgelieferten Dry-Run-Zustand aus; dann vertraut das Ziel dem Remote-Bouncer, der den Dry-Run selbst durchsetzt (siehe „Dry-Run (Bouncer)“). Empfohlen: ein Bouncer-Agent auf dem Proxy-Host prüft und schreibt die Datei lokal. |
| Sicherheit Pull-Endpunkt | TLS 1.3 nur mit X25519MLKEM768 (5.11, Pflicht, kein Fallback). Authentifizierung je Abnehmer: Bouncer-Agent per mTLS mit hybrider Kanalbindung (registrierter hybrider Schlüssel); Reverse-Proxys/Provider per Token (klassische Authentifizierung, ohne Kanalbindung, da kein hybrider Schlüssel; 5.11). Pull-Token: ≥ 256 Bit Zufall, gehasht gespeichert, an genau eine Zone und konfigurierte Abnehmer-Netze gebunden, mit Ablaufdatum; Anlage und Widerruf durch `operator`/`admin`; Widerruf über die Sperrliste (2.3), sofort ungültig. Nur lesend; nur an konfigurierte Netze gebunden; rate-limitiert. | Der Endpunkt verteilt nur die Blockliste und nimmt keine Daten entgegen. Er reicht Snapshots/Deltas unverändert inkl. Master-Signatur durch und kann sie nicht verändern; die Listenintegrität hängt daher nicht an der Token-Authentifizierung, sondern an der Ende-zu-Ende-Signatur des Masters (Abschnitt 3). |
| Sicherheit Bouncer-Agent | Prüft vor dem Anwenden die hybride Master-Signatur (Ed25519 + ML-DSA-65, beide gültig) gegen den gepinnten Master-Schlüssel sowie Zone, monotone `version` und `valid_until`; ungültige Listen werden verworfen, die Sperren des zuletzt gültigen Standes bleiben bis zu ihrem eigenen Ablauf aktiv (ADR-0025). Gleiches gilt für Proxy-Plugins. Validiert Einträge als typisierte IP/CIDR, wendet Never-Block-Menge/Allowlist an und übergibt keine unvalidierten Strings an Systemwerkzeuge. Erzwingt vor jedem Schreiben ins Ziel selbst dieselben Prüfungen wie der Enforcer-Prozess (2.2: Präfixbreite inkl. Admin-Ausnahme und Untergrenze, Überlappung mit Never-Block-Menge/Allowlist mit Lücken-Ausschneiden, TTL-Deckel, Raten-/Mengenbegrenzung). | Ein kompromittierter Remote-Bouncer kann keine Sperren einschleusen oder entfernen, nur Listen zurückhalten (bis `valid_until`). Gleiche Schutzregeln wie beim Client-Enforcer (2.2). |
| Privilegientrennung Bouncer-Agent | Analog 2.2: Netzwerk und Signaturprüfung laufen als unprivilegierter Prozess; nur ein kleiner Prozess hält die für `pfctl` bzw. die Firewall-API nötigen Rechte und nimmt über lokale IPC ausschließlich typisierte IP/CIDR-Werte entgegen (Prüfungen wie in 2.2). FreeBSD: eigener Benutzer, Rechte beschränkt auf die eigene pf-Tabelle. Windows: Betrieb als Dienst mit eingeschränktem Dienstkonto, soweit die Firewall-API das erlaubt. | Fehler im Netzwerk- oder Parsercode führen nicht zu administrativen Rechten auf dem Zielhost. |
| Never-Block-Menge und Allowlist (Bouncer-Agent) | Never-Block-Menge lokal automatisch abgeleitet wie beim Client (2.2 Selbstschutz): eigene Interface-IPs, Default-Gateway, DNS-Resolver, Endpunkt des Remote-Bouncers. Für Remote-Bouncer (Cloudflare, AWS WAF, OPNsense/pfSense) besteht die Never-Block-Menge aus der Master-Allowlist (global und zonal) plus konfigurierten Betreiber-Adressen (Admin-Netze, Master-Endpunkte, eigene Egress-Adressen). Die Allowlist kommt als Teil der signierten Daten vom Master (gleiche hybride Signatur wie die Blockliste) und ist zusätzlich lokal konfigurierbar. Beides wird beim Schreiben ins Ziel immer angewendet. | Der Agent holt nur die Blockliste, braucht aber dieselben Schutzmengen wie der Client; die Allowlist ist so manipulationssicher, die lokale Ableitung verhindert Selbstaussperrung. |
| Obergrenze im Ziel (Bouncer-Agent) | Konfigurierbare Obergrenze für Einträge im Ziel (pf-Tabelle, Windows-Firewall) gemäß „Harte Obergrenzen“ (5.5); bei Überschreitung Verdrängung nach niedrigstem Score bzw. kürzester Rest-TTL und Alarm (2.7). Windows: Sammelregeln mit Adresslisten statt einer Regel pro IP. | Verhindert Selbst-DoS und Performanceprobleme der Windows-Firewall bei vielen Einzelregeln. |
| Zugangsdaten zum Ziel | Als Secrets, nicht in Config-Dateien im Repo | Der Bouncer hält API-Schlüssel der Zielsysteme; diese Verbindungen sind „best effort“ (5.11). API-Zugangsdaten mit minimalen Rechten (nur Ändern der eigenen IP-Liste/Regelgruppe) und möglichst kurzer Laufzeit bzw. Rotation. Einschränkung: Der Transport zu externen APIs ist nur best effort PQ-geschützt, die Zugangsdaten sind bei klassischem Fallback „harvest now, decrypt later“ ausgesetzt. Weitere Einschränkung: Ziele mit Remote-API (OPNsense/pfSense, Cloudflare, AWS WAF) können die Master-Signatur nicht selbst prüfen; dort ist der Remote-Bouncer vertrauenswürdige Komponente. |
| Validierung | Decisions als typisierte `IpNet`-Werte, vor dem Absenden an das Ziel geprüft; Never-Block-Menge/Allowlist gelten auch hier; vor jedem Schreiben ins Ziel prüft der Remote-Bouncer dieselben Grenzen wie der Enforcer-Prozess (2.2: Präfixbreite, Überlappung statt nur Gleichheit, TTL-Deckel, Raten-/Mengenbegrenzung) und regelt ausdrücklich gleich: Admin-Ausnahme nur mit signiertem `override_class = admin_wide` samt `audit_id` (vom Bouncer bzw. Bouncer-Agent selbst gegen die Master-Signatur geprüft), absolute Untergrenze (Standard /16, /32, nur enger konfigurierbar), TTL-Pflicht und Obergrenze für breite Blocks sowie Lücken-Ausschneiden bei Überlappung (zerlegte Teilpräfixe zählen gegen die Obergrenzen); Zerlegungen/Ablehnungen werden an den Master gemeldet (Metrik/Status). | Gleiche Schutzregeln wie beim Client-Enforcer. |
| Dry-Run (Bouncer) | Dry-Run gilt auch für Remote-Bouncer (Cloudflare, AWS WAF, OPNsense) und Bouncer-Agent (FreeBSD/Windows) mit derselben Logik wie bei Clients (2.2, 5.5). Remote-Bouncer (am Master registriert, eigenes Zertifikat): lokaler Schalter (nur root/privilegierter Prozess), vom Master signierter Schalter je Bouncer (an die Bouncer-ID gebunden), Zonen-Schalter und master-globaler Schalter; wirksam ist die Oder-Verknüpfung. Bouncer-Agents und Pull-Konsumenten (nginx/Traefik/Envoy) sind dem Master keine Identität (sie authentifizieren sich am Remote-Bouncer) und haben keinen Master-Schalter; Bouncer-Agents kennen nur den lokalen Schalter. Im Dry-Run schreibt der Remote-Bouncer nichts Neues in Firewalls/WAFs und meldet „würde sperren“ (2.7); Entfernungen laufen weiter, bereits gesetzte Einträge laufen per TTL aus. Ist für einen Remote-Bouncer Dry-Run wirksam (eigener Schalter, Zone, global), liefert er über seinen Pull-Endpunkt und an angeschlossene Bouncer-Agents keine neuen Sperreinträge aus (nur die vor Eintritt bestehenden Einträge bis zu deren TTL; Entfernungen weiterhin); die Garantie wird am Remote-Bouncer durchgesetzt, nicht beim Konsumenten. Befristung (2.2), Initial-Abgleich beim Verlassen und das Verhalten bei Ablauf von `valid_until` (im Dry-Run bleiben, Alarm) wie in 2.2. | Einführung ohne Eingriffsrisiko auch für Remote-Ziele; kein unkontrolliertes Scharfschalten bei Ausfall des Masters. |
| Ablauf und Bereinigung (Ziele ohne native TTL) | Jeder ins Ziel geschriebene Eintrag trägt sein `expires_at` mit (Cloudflare, AWS WAF, pf-Tabelle, Windows-Firewall); Remote-Bouncer und Bouncer-Agent entfernen abgelaufene Einträge selbst. Eigene Einträge sind eindeutig markiert (eigene Liste/Tabelle/Regelgruppe); beim Start gleichen sie das Ziel mit der aktuellen Blockliste ab und entfernen verwaiste und abgelaufene Einträge. Bekannte Einschränkung: Fällt der Bouncer ohne Wiederanlauf aus, bleiben Einträge bis zur nächsten Bereinigung bestehen. Überwachung: Metrik und Alarm „Bouncer nicht synchron“ (2.7). | Hält „keine permanenten Sperren“ (5.6) auch dort ein, wo das Ziel keine native TTL kennt. |
| Größenlimits der Ziele | Die Limits des Ziels (z. B. Cloudflare-/AWS-Listen) sind je Ziel konfiguriert. Bei Erreichen werden Einträge nach der Regel der harten Obergrenzen verdrängt (niedrigster Score bzw. kürzeste Rest-TTL, 5.5) und ein Alarm ausgelöst; bestehende Allow-/Never-Block-Regeln werden nie überschrieben. | Überlauf führt zu einem definierten Verhalten statt zu API-Fehlern oder zufälligem Verlust. |

### 2.11 Webpanel (optional)

Separates Frontend, nicht Teil des Master-Binaries; eigenes Deployment (statische Dateien auf beliebigem Webserver/Reverse-Proxy). Der Master funktioniert vollständig ohne Panel; alles im Panel geht auch über REST-API und CLI.

| Aufgabe | Technologie | Begründung |
|---|---|---|
| UI-Framework | React + TypeScript | Etabliert, typisierter Client. |
| Build | Vite | Erzeugt statische Dateien. |
| Datenabruf | `@tanstack/react-query` | Caching/Refetch für API-Daten. |
| Routing | `react-router` | Seitenstruktur des Panels. |
| Charts | `recharts` (alternativ `echarts`) | Verlauf und Top-Listen der Statistik. |
| API-Client | `openapi-typescript` + `openapi-fetch` | Generiert den TypeScript-Client aus der OpenAPI-Spezifikation des Masters (`utoipa`). |
| Tests | `vitest`, Playwright (`@playwright/test`) | Unit- bzw. E2E-Tests. |
| Lint | `eslint` | Standard. |

| Funktion | Beschreibung |
|---|---|
| Policies/Optionen | Pro Zone setzen. |
| Verbindungen | Peer- und Community-Verbindungen anlegen, ändern, entfernen. Sende-/Empfangsmodus je Verbindung einstellbar (`send_enabled`, `receive_mode` = `apply`/`observe`/`none`, 5.7). |
| Clients | Freigabe (`pending` → `active`) und Sperre (`suspended`). |
| Dry-Run | Status (`dry_run`, wirksam, Quelle: lokal / Master-Client-/Bouncer-Schalter / Master-Zone / Master-global, ggf. Ablaufzeitpunkt) je Client, Bouncer, Zone und Master anzeigen (Konsumenten, die den Dry-Run nur über den vorgelagerten Remote-Bouncer erhalten, sind gekennzeichnet) und Master-, Zonen- bzw. Client-/Bouncer-Schalter am Master umschalten, optional mit Ablaufzeitpunkt (nur `admin`, Zonen-Schalter `admin` der Zone bzw. master-weit, Audit-Log); dieselben Funktionen über REST-API und CLI. |
| Statistik Dry-Run | „Würde sperren“ und „würde abgelehnt“ je Client, Bouncer, Zone und Master: Anzahl, Top-IPs, Ablehnungsgrund (Never-Block, Allowlist, Präfix-Grenze, Obergrenze). Ablehnungsgründe mit konkreten IPs (insbesondere Never-Block/Allowlist) erst ab Rolle `operator`; `viewer` sieht nur aggregierte Zähler (5.9). |
| Access-Accounts verwalten | Nur am Access-Master (Rolle `access`): Accounts und deren registrierte Master-Public-Keys einsehen, sperren (`suspended`) und entfernen; Statistik je Account. Access-Accounts sind eine master-weite Ressource: Sperren, Entfernen und Freigabe von Neuregistrierungen nur durch master-weite `admin`; `viewer`/`operator` sehen `login_identity` nur maskiert (5.9). Account-Inhaber verwalten ihre eigenen Schlüssel und Tokens im Access-Portal (2.12). Dieselben Funktionen stehen über REST-API und CLI bereit. |
| Statistik IPs | Top-IPs, Verlauf, Szenarien, aktive Decisions. |
| Statistik Quellen | Pro Client, Zone, Peer, Community-Quelle: Anzahl Signale/Decisions, Bestätigungs-/Fehlalarmquote, Trust. Über `receive_mode = observe` empfangene Decisions sind sichtbar (als nicht durchgesetzt gekennzeichnet) und werden nie verteilt. |

Kommunikation: ausschließlich über die REST-Admin-API; Aggregation erfolgt serverseitig (2.3), nicht im Browser. Das Panel zeigt nur Daten im Geltungsbereich der angemeldeten Rolle; die Filterung erfolgt serverseitig (5.9). Empfohlen: Panel und API unter derselben Origin über Reverse-Proxy (kein CORS); falls nötig CORS mit Credentials nur für explizit konfigurierte Origins derselben Site (gleiche registrierbare Domain); Cross-Site-Betrieb wird nicht unterstützt (konsistent mit `SameSite=Strict`, 5.9). Der Reverse-Proxy liefert das Panel mit strikter Content-Security-Policy (kein Inline-Script, `frame-ancestors 'none'`) aus. Strings aus Peers, Community und Clients (Szenarionamen, Peer-IDs, `scenarios`) rendert das Panel ausschließlich als Text (kein `dangerouslySetInnerHTML`); die Validierung erfolgt serverseitig (5.9). Die Regel „Admin-API standardmäßig nur Loopback/Management-Netz" bleibt bestehen. Authentifizierung, Rollen und Sessions: 5.9.

### 2.12 Access-Master

Gleiches Binary und gleiche Crates wie der Master; ein normaler, verbürgter Sub-Master (Aufnahme auf Community-Ebene wie in 5.4) mit eingeschalteter Rolle `access`. Jeder verbürgte Community-Teilnehmer kann zusätzlich einen Access-Master anbieten; dieser nutzt die `operator_id` des Betreibers (keine zusätzliche Stimme). Zusätzlich:

| Aufgabe | Crate / Technologie | Begründung |
|---|---|---|
| Self-Service-Registrierung (Login) | OIDC-Login (z. B. GitHub, Google) über `openidconnect` (Authorization Code + PKCE) oder verifizierte E-Mail-Adresse (einmaliger, kurzlebiger Bestätigungslink; der Versand erfolgt über die Mail-Anbindung des Betreibers); bekannte Wegwerf-E-Mail-Domains werden bei der Registrierung abgelehnt (pflegbare, konfigurierbare Liste); E-Mail-Adressen werden vor Vergleich, Domain-Prüfung und Hashen des Sperreintrags kanonisiert (Kleinschreibung, Entfernen von Plus-Suffixen, anbieterspezifische Punkt-Regeln konfigurierbar); bei OIDC zählen nur Identitäten mit vom Provider als verifiziert gemeldeter E-Mail, und die Wegwerf-Domain-Prüfung gilt auch für diese E-Mail; keine manuelle Freigabe | Geringe Einstiegshürde für kleine Setups; ein Account = eine Betreiberidentität (`account_id`, 6.7); die Wegwerf-Domain-Sperre erschwert billige Sybil-Accounts, ohne echte Nutzer auszuschließen. |
| Enrollment-Token | Nach dem Login sofort ein Token (hohe Entropie, einmalig, kurzlebig, an den Account gebunden) mit den Fingerprints der Access-Master-CA, des hybriden Access-Master-Schlüssels und des hybriden Community-Master-Schlüssels (hybride Schlüssel jeweils Ed25519 + ML-DSA-65). Auslieferung über den per Login geschützten Web-Kanal; der kleine Master löst ihn per CLI ein (`swarmblockctl community join --token-file <pfad>` oder Token über stdin, nie als Argument, damit er nicht in Shell-History und Prozessliste landet) und pinnt alle drei Fingerprints. Der Account-Inhaber kann offene Tokens im Portal invalidieren; die Zahl offener (noch nicht eingelöster) Tokens pro Account ist konfigurierbar begrenzt. | Vertrauenswürdiger Bezug des Access-Master- und des Community-Master-Schlüssels, ohne die PQ-Strenge der Verbindung aufzuweichen. |
| Access-Portal | Eigener öffentlicher HTTPS-Listener (3), nur bei Rolle `access`, getrennt von Admin-API und Datenpfad. Sessions, CSRF-Schutz und Content-Security-Policy wie 5.9 (Cookies `HttpOnly`, `Secure`, `SameSite=Strict`). OIDC mit `state`, `nonce` und fest konfigurierten Redirect-URIs. Rate-Limits (`governor`) pro echter Client-IP (Trusted-Proxy-Regeln wie 5.1) sowie pro Ziel-E-Mail-Adresse bzw. -Domain. Bestätigungslinks einmalig und kurzlebig. Das Portal bietet nur Registrierung, Login, Token-Ausgabe und Self-Service des eigenen Accounts (registrierte Schlüssel mit Fingerprint und Zeitpunkt einsehen und widerrufen, offene Tokens invalidieren, Account löschen), keine Admin-Funktionen. | Ein öffentlicher, unauthentifizierter Listener braucht eigene Härtung; das Limit pro Ziel-Adresse verhindert Mail-Bombing fremder Adressen über die Registrierung. |
| Join und Schlüsselregistrierung | Der kleine Master erzeugt sein hybrides Schlüsselpaar (Ed25519 + ML-DSA-65) lokal und registriert den Public Key beim Einlösen des Tokens (Schlüssel verlässt den kleinen Master nie). Zusätzlich erhält er ein kurzlebiges Zertifikat der internen CA des Access-Masters (wie Clients, 2.3) mit SAN/URI aus `account_id` und Rolle `small_setup`; Rotation über die Enrollment-API, Widerruf über die Sperrliste (2.3). Beim Join wird die konfigurierbare maximale Zahl registrierter Schlüssel pro Account erzwungen (5.4). Jede Token-Ausstellung, Token-Einlösung und Schlüsselregistrierung wird dem Account-Inhaber gemeldet (E-Mail bzw. Hinweis im Portal) und im Audit-Log protokolliert. Neue Schlüssel starten mit Minimalgewicht und erhalten erst nach einer konfigurierbaren Karenzzeit den Account-Trust; der Inhaber kann in dieser Zeit widerrufen (Benachrichtigung s. o.). Bewusste Festlegung: Keine verpflichtende Bestätigung neuer Schlüssel im Web-Account; Schutz über einmaligen, kurzlebigen Token, Benachrichtigung des Inhabers und Self-Service-Widerruf. Verbindung kleiner Master ↔ Access-Master mit denselben Regeln wie Peer-Verbindungen: TLS 1.3, X25519MLKEM768, hybride Kanalbindung, hybride Signaturen (5.11). | Keine Abschwächung gegenüber Peer-Verbindungen. |
| Rate-Limiting | `governor` (keyed) für Registrierungs- und Join-Endpunkt (streng) sowie pro Account für Signale | Schutz vor Massenregistrierung und Flooding. |
| Account-Verwaltung | Tabelle `access_accounts` (6.7); Access-Accounts sind eine master-weite Ressource (keiner Zone zugeordnet); Sperre und Entfernung nur durch master-weite `admin` (Webpanel 2.11, REST-API, CLI); `viewer`/`operator` sehen `login_identity` nur maskiert (5.9); bei Entfernung landen Zertifikat (der kleinen Master) und Schlüssel auf der Sperrliste (2.3). Bei Entfernung wegen Missbrauch bleibt ein Sperreintrag mit einem Hash der kanonisierten `login_identity` (kein Klartext; bei OIDC zusätzlich Issuer + Subject) bestehen; eine Neuregistrierung mit dieser Identität erfordert eine Freigabe durch einen master-weiten `admin`. Der Account-Inhaber kann seine Schlüssel im Portal selbst widerrufen (→ Sperrliste) und seinen Account löschen; bei Selbstlöschung wird kein Sperreintrag angelegt (Datenminimierung). Die Aufbewahrungsdauer des Sperreintrags ist konfigurierbar (5.10). | Missbrauch einzelner Accounts ist ohne Eingriff in die Community abstellbar, ohne dass der Missbraucher sofort mit frischem Start-Trust und neuem Rate-Limit-Budget neu startet; gekaperte Logins oder Schlüssel kann der Inhaber selbst beenden. |
| Aggregation | Jedes kleine Setup zählt wie ein Client einer Zone des Access-Masters; Zähleinheit ist der Account (`account_id`), mehrere Master eines Accounts zählen wie ein Client, Zonengröße ist die Anzahl `active` Accounts. Eigenes Diversitäts-Quorum über verschiedene Accounts (ASN/Subnetze erhöhen nur das Gewicht; `maxminddb`, wie 2.4; ASN-Bonus nur für ASNs, die der Access-Master selbst aus der Verbindungs-IP ableitet, pro Stimme gedeckelt, konfigurierbar), Trust je Account; das `single_source`-Flag der kleinen Master schließt dort nicht vom Quorum aus, da der Access-Master selbst die Diversitätsebene ist. Mindest-`k` am Access-Master: mindestens zwei unabhängige Accounts für ein Quorum ohne `single_source`; darunter (auch bei einem einzelnen Account) geht eine Meldung bei `send_enabled` nur mit `single_source = true` hinaus (abweichend von `k = 1` → `shareable = false`, 5.3, da der Access-Master als Aggregator dient). Erst das Quorum-Ergebnis geht ohne `single_source` mit der `operator_id` des Betreibers und Origin-Signatur des Access-Masters an die Community, mit signierter Evidenz (Anzahl unabhängiger Accounts und ASNs/Subnetze, auf denen das Quorum beruht); Beiträge unterhalb des Quorums gehen nur als `single_source` | Gefälschte Identitäten bleiben im Access-Master hängen; für die Community zählt er wie ein normaler Sub-Master: Sub-Master und Access-Master eines Betreibers zusammen eine Stimme pro `operator_id` (5.8). Die Evidenz ist Selbstauskunft des Access-Masters, nur über Trust/Fehlalarmquote seines Betreibers abgesichert (bekannte Einschränkung); der Empfänger zeigt/loggt die gemeldete ASN-Zahl, sie fließt aber nicht in den ASN-Bonus ein (5.8). |
| Schutzregeln | Trust-Zuwachs nur bei unabhängigen Bestätigungen, Trust-Deckel, Rate-Limits, Quellen-Limits, Sybil-Bremse pro Account gelten innerhalb des Access-Masters sinngemäß (5.3 bis 5.5, 5.7); die Regel „Quorum nur mit Beiträgen ohne `single_source`“ gilt am Access-Master nicht, sie gilt erst gegenüber der Community für das Quorum-Ergebnis (Aggregation) | Bestehende Mechanismen werden weiterverwendet, nicht abgeschwächt. |
| Sende-/Empfangsmodus | Kleine Setups wählen wie alle Verbindungen `send_enabled` und `receive_mode` (`apply`/`observe`/`none`, 5.7); Community-Vorschläge kommen nur über den Access-Master. | Einheitliches Verhalten für alle Verbindungsarten. |
| Durchreichen des Schlüsselverzeichnisses | Der Access-Master reicht das hybrid signierte Schlüsselverzeichnis des Community-Masters (2.4) unverändert an kleine Master durch; die Signatur des Community-Masters bleibt erhalten. Der kleine Master prüft Community-Vorschläge selbst gegen Verzeichnis und Origin-Signaturen (5.2), gegen den beim Join gepinnten Community-Master-Schlüssel. | Der Access-Master kann Vorschläge weder fälschen noch verändern, nur zurückhalten; er ist kein Single Point of Trust. |

---

## 3. Transport und API

| Strecke | Wahl | Begründung |
|---|---|---|
| Client ↔ Master | gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybride Kanalbindung (5.11) | Server-Streaming für Deltas ohne Polling; Protobuf spart Bandbreite bei 10.000+ Clients; HTTP/2-Multiplexing. |
| Kleiner Master ↔ Access-Master | wie Master ↔ Master: gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybride Kanalbindung + hybride Signaturen; Access-Master-CA und hybrider Access-Master-Schlüssel aus dem Enrollment-Token gepinnt; der kleine Master authentifiziert sich mit dem Zertifikat der Access-Master-CA (`small_setup`, 2.12) | Gleiche Regeln wie Peer-Verbindungen; keine Abschwächung für kleine Setups. |
| Master ↔ Master | gRPC (`tonic`), mTLS (TLS 1.3, X25519MLKEM768) + hybride Kanalbindung + hybride Signaturen (Ed25519 + ML-DSA-65) auf Payload-Ebene | Signaturen auf Nachrichtenebene bleiben auch bei Weiterleitung über Dritte (Community) prüfbar; mTLS allein authentifiziert nur den Kanal. |
| Admin | REST (`axum`), JSON, OpenAPI | Gut skriptbar, Browser-/curl-tauglich, getrennt vom Datenpfad (eigener Listener/Port). Standardmäßig nur an Loopback bzw. ein konfiguriertes Management-Netz gebunden; TLS Pflicht (CLI ↔ Admin-API und Reverse-Proxy des Webpanels ↔ Admin-API: TLS 1.3 nur mit X25519MLKEM768, 5.11); Rate-Limit (`governor`) für Authentifizierung und schreibende Endpunkte; alle schreibenden Operationen werden im Audit-Log (`audit_events`) protokolliert. Das Webpanel nutzt ausschließlich diese API (bevorzugt gleiche Origin über Reverse-Proxy, kein CORS; falls nötig CORS mit Credentials nur für explizit konfigurierte Origins derselben Site; die API prüft bei schreibenden Anfragen den `Origin`-Header, 5.9). Das Rate-Limit gilt pro Konto und pro echter Client-IP (Regeln wie 5.1, 5.9). |
| Metriken/Health | HTTP (`/metrics`), eigener Listener/Port, getrennt von Admin-API und Datenpfad; `tonic-health` für gRPC | Standardmäßig nur an Loopback bzw. ein konfiguriertes Management-Netz gebunden wie die Admin-API; optional mTLS oder Token. Keine IP-Adressen als Labels; `tonic-health` gibt nur den Gesundheitszustand preis, keine Details (2.7). |
| Access-Portal (nur Rolle `access`) | HTTPS (`axum`), eigener Listener/Port, getrennt von Admin-API und Datenpfad; öffentlich erreichbar; TLS 1.3, X25519MLKEM768 bevorzugt (Browser-Pfad best effort, 5.11) | Selbstregistrierung, OIDC-Callback, E-Mail-Bestätigung und Token-Ausgabe (2.12) brauchen einen unauthentifizierten Zugang, den die auf Loopback/Management-Netz beschränkte Admin-API nicht bietet; Härtung und Funktionsumfang: 2.12. |
| Fallback Pull | HTTPS GET auf hybrid signierten Snapshot; Rollback-Schutz wie bei der Signatur der Blockliste | Für Umgebungen, in denen langlebige HTTP/2-Streams nicht möglich sind. |

Protokolldetails (Entwurf):

| Punkt | Festlegung |
|---|---|
| Blocklist-Synchronisation | `Subscribe(from_version)` → erst Snapshot (falls Cursor zu alt), dann Deltas. Jede Änderung trägt eine monotone `version` pro Zone. Remote-Bouncer nutzen denselben Stream über ihre eigene, nur lesende Identität. |
| Signatur der Blockliste | Der Master signiert jeden Snapshot und jedes Delta hybrid (Ed25519 + ML-DSA-65); die Signatur deckt `zone_id`, `version` (Cursor) und `valid_until` ab. Gilt für Clients, Remote-Bouncer und Pull-Pfad gleichermaßen. Der Remote-Bouncer reicht beides unverändert inkl. Signatur über den Pull-Endpunkt durch. Clients (`swarmblockd`), Bouncer-Agent und, wo das Ziel es zulässt, Proxy-Plugins prüfen vor dem Durchsetzen beide Signaturteile gegen den gepinnten hybriden Master-Schlüssel sowie Zone, Versions-Monotonie (`version`) und `valid_until`; ungültige Listen werden verworfen, die Sperren des zuletzt gültigen Standes bleiben bis zu ihrem eigenen Ablauf aktiv (ADR-0025). Der Master-Dry-Run-Zustand, der Zonen-Dry-Run und der vom Master gesetzte Client-/Remote-Bouncer-Dry-Run (an die `client_id` bzw. Bouncer-ID gebundene Steuerinformation, jeweils mit optionalem Ablaufzeitpunkt und Master-Zeit) sind Teil der signierten Daten (gleiche Signatur, `version`, `valid_until`, Rollback-Schutz); unsignierte oder ungültige Angaben werden ignoriert, der Client bzw. Bouncer bleibt im zuletzt gültigen Zustand. Läuft `valid_until` der Dry-Run-Information ab und ist der Master nicht erreichbar, bleibt ein Client/Bouncer im Dry-Run und löst einen Alarm aus (auch an master-weite `admin`/Betreiber); nur ein bewusst gesetzter Ablaufzeitpunkt bzw. die optionale Höchstdauer beendet den Dry-Run. Ablaufzeitpunkte werden gegen monotone lokale Zeit ab Empfang bzw. die signierte Master-Zeit geprüft, nicht allein gegen die Wanduhr. Bouncer-Agents und Pull-Konsumenten erhalten keine gebundene Steuerinformation; für sie setzt der Remote-Bouncer den Dry-Run durch (2.10). Rollback-Schutz für alle signierten Snapshots (Stream, Fallback Pull, Veröffentlichung 2.4): Empfänger akzeptieren nur Snapshots mit `version` ≥ zuletzt akzeptierter Version und noch gültigem `valid_until`; ein alt, aber gültig signierter Snapshot kann so Allow-Overrides und Revocations nicht zurückdrehen. Ziele ohne Prüfmöglichkeit (Datei-/HTTP-Provider, Remote-API-Ziele) vertrauen dem Remote-Bouncer (2.10). |
| Idempotenz | Signale haben client-generierte `signal_id` (UUIDv7); Master dedupliziert. |
| Batching | Clients senden Batches (z. B. alle 1–5 s oder ab N Signalen), nicht Einzel-Events. |
| Backpressure | Server-seitige Limits pro Stream, Clients puffern in Outbox (SQLite). |
| Versionierung | Protobuf-Pakete mit Major-Version (`swarmblock.v1`), additive Änderungen. |
| Auth-Identität | Client-ID, Zone und Rolle (`client`, `bouncer`, `small_setup`; bei `small_setup` statt Client-ID/Zone die `account_id`) werden aus dem von der eigenen CA ausgestellten Zertifikat (SAN/URI) abgeleitet. `peer`, `upstream_community`, `downstream_submaster` und `access` ausschließlich aus der lokal konfigurierten Peer-Tabelle (6.4) anhand des gepinnten Zertifikats/Schlüssels. Nie aus Payload-Feldern oder HTTP-Headern. Eine Identität hat genau eine Rolle; jeder Endpunkt prüft die Rolle. Die Rolle `bouncer` darf keine Signale senden. |
| Kanalbindung | Direkt nach dem Handshake und vor jeglichen Anwendungsdaten signiert jede Seite mit ihrem hybriden Schlüssel (Ed25519 + ML-DSA-65) eine kanonische Struktur: Kontext-Label `swarmblock-channel-binding-v1`, eigene Rolle/Richtung (`initiator`/`responder`), Key-IDs beider Seiten (Hash der hybriden Public Keys), Fingerprints beider TLS-Zertifikate, Protokollversion und TLS-Exporter-Wert (RFC 8446/5705, Exporter-Label `swarmblock-channel-binding-v1`). Jede Seite verwirft die Bindung, wenn die Gegenseite ihre eigene Rolle verwendet (Reflection-Schutz). Geprüft wird gegen den registrierten bzw. gepinnten hybriden Schlüssel der erwarteten Identität, nie gegen einen mitgelieferten Schlüssel; beide Teilsignaturen müssen gültig sein, sonst wird die Verbindung abgebrochen. TLS-Session-Resumption und 0-RTT (Early Data) sind auf allen eigenen Pfaden deaktiviert (5.11). |

---

## 4. Skalierungsmodell

### 4.1 Ein Binary, zwei Modi

Das Master-Binary wird über Konfiguration und Cargo-Features gesteuert. Der Kern kennt nur Traits.

```rust
#[async_trait]
trait DecisionStore: Send + Sync {
    async fn upsert_signals(&self, batch: &[Signal]) -> Result<()>;
    async fn active_decisions(&self, zone: ZoneId, since: Version) -> Result<Vec<DecisionDelta>>;
    async fn put_decision(&self, d: &Decision) -> Result<Version>;
    async fn expire(&self, now: Timestamp) -> Result<u64>;
}

#[async_trait]
trait DecisionBus: Send + Sync {
    async fn publish(&self, delta: &DecisionDelta) -> Result<()>;
    async fn subscribe(&self, zone: ZoneId, from: Version) -> Result<BoxStream<DecisionDelta>>;
}
```

| Trait | Small | Large |
|---|---|---|
| `DecisionStore` | SQLite (`sqlx`) | PostgreSQL (`sqlx`) |
| `DecisionBus` | `tokio::sync::broadcast` | NATS JetStream |
| Zähler/Rate-Limits | In-Memory (`governor`, `moka`) | Valkey (geteilter Zustand) |

### 4.2 Setups

| Eigenschaft | Small | Large |
|---|---|---|
| Prozesse | 1 Master-Binary (optional Client auf demselben Host) | N zustandslose Master-Instanzen hinter LB |
| Storage | SQLite-Datei | PostgreSQL (Primary + Replicas) |
| Fan-out | in-process | NATS JetStream |
| Clients pro Master | 1 bis einige hundert | bis 10.000+ (und mehr durch zusätzliche Instanzen) |
| Betrieb | `systemctl start`, eine Config-Datei | Helm/Kustomize, externe Abhängigkeiten |
| HA | keine (Backup der SQLite-Datei, z. B. `litestream` optional) | Instanzen redundant; DB und Bus nach deren eigenen HA-Mechanismen |

### 4.3 Horizontale Skalierung im Large-Setup

| Maßnahme | Beschreibung |
|---|---|
| Zustandslose Instanzen | Jede Instanz hält nur Caches; Wahrheit liegt in DB/Bus. Neustart/Skalierung jederzeit. |
| Streams verteilen | Jeder Client hält einen Server-Stream zu *einer* Instanz; der LB verteilt per Connection (least-connections). Reconnect mit `from_version` ist verlustfrei. |
| Schreibpfad | Signale werden gebatcht und per Bulk-Insert in PostgreSQL geschrieben; Scoring-Aggregation inkrementell. |
| Sharding nach IP-Präfix | Aggregations-Schlüssel ist ein Hash über das Präfix (IPv4 /24-Bucket, IPv6 /64-Bucket) → gleiche Quelle landet im selben Shard (NATS-Subject-Partitionierung bzw. PostgreSQL-Partitionen nach Hash). Scoring-Worker arbeiten pro Shard. |
| Lese-Entlastung | Blocklist-Reads aus Replicas und `moka`-Cache; Deltas aus dem Bus statt aus der DB. |
| Master-Hierarchie als Skalierung | Mehrere Master (Zonen) entlasten sich gegenseitig; Community-Master verarbeitet nur aggregierte Signale. |

Bewusst nicht Teil des Entwurfs: verteilter Konsens zwischen Master-Instanzen (Raft o. Ä.). Die Datenbank ist die einzige Koordinationsstelle.

---

## 5. Scoring-Modell und Missbrauchsschutz

Ziel: Eine IP darf nicht durch wenige Fehlversuche, gefälschte Quell-Adressen oder einen einzelnen bösartigen/kompromittierten Teilnehmer global gesperrt werden.

### 5.1 Was überhaupt als Signal zählt (Spoofing-Ausschluss)

| Regel | Begründung |
|---|---|
| Nur Ereignisse aus **abgeschlossenem TCP-Handshake** (HTTP, SSH, SMTP-Auth, IMAP etc.) oder authentifizierten Anwendungs-Logs sind signalfähig. | Bei TCP mit vollständigem Handshake kann ein Angreifer die Quell-IP nicht beliebig fälschen (er müsste die Antworten empfangen). |
| **UDP-basierte Dienste** (DNS, NTP, SSDP, QUIC-Initial u. a.) liefern **keine** Signale, außer das Protokoll hat eine Rückwärts-Verifikation (z. B. QUIC mit Retry-Token / abgeschlossener Handshake). | Quell-IPs sind bei UDP trivial fälschbar (Reflection). Das ist das Haupt-Poisoning-Risiko und wird ausdrücklich ausgeschlossen. |
| Bei Reverse-Proxy/CDN: Client-IP nur aus `X-Forwarded-For`/`PROXY`-Protokoll, wenn der direkte Peer in der konfigurierten **Trusted-Proxy-Liste** steht. `X-Forwarded-For` wird **von rechts nach links** ausgewertet; maßgeblich ist der erste Eintrag, der **nicht** in der Trusted-Proxy-Liste steht. Kommt der Header nicht von einem vertrauten direkten Peer, wird er ignoriert und die TCP-Peer-Adresse verwendet. `PROXY`-Protokoll nur auf Listenern, die ausschließlich von vertrauten Proxys erreichbar sind. | Sonst kann jeder per Header beliebige IPs „melden“; bei mehrstufigen Ketten oder anhängenden Proxys sind die linken Einträge angreiferkontrolliert. |
| Szenarien beschreiben **Verhalten**, nicht einzelne Fehler: z. B. ≥ N fehlgeschlagene Logins gegen ≥ M Konten innerhalb eines Fensters, Scans vieler 404-Pfade, Exploit-Signaturen. | Einzelne Fehlversuche (Tippfehler) lösen kein Signal aus. |
| Interne/Allowlist-IPs werden **vor** der Signalerzeugung im Client verworfen. | Kein Rauschen, kein Eigenbeschuss. |
| IPs werden ausschließlich aus fest definierten, am Zeilenformat verankerten Feldern des jeweiligen Dienst-Logs extrahiert (z. B. strukturierte journald-Felder oder verankerte Regex-Gruppen), nie aus frei vom Nutzer beeinflussbaren Teilen (Benutzername, URL, User-Agent). Logquellen werden nur gelesen, wenn Besitzer/Rechte geprüft sind (nicht von unprivilegierten Nutzern beschreibbar); bei journald werden vertrauenswürdige Felder wie `_PID`/`_SYSTEMD_UNIT`/`_UID` zur Herkunftsprüfung verwendet. | Verhindert Log-Injection und Signale aus gefälschten Logzeilen. |
| Syslog-Empfang nur per TCP von konfigurierten Absender-IPs (Allowlist); empfohlen: TLS (RFC 5425) mit Client-Zertifikat des Absenders. Ohne TLS gilt Syslog als Quelle mit reduziertem Vertrauen (keine lokale Sofortsperre, Signale nur mit reduziertem Gewicht, konfigurierbar). Ingest-Rate-Limit pro Absender. UDP-Syslog wird nicht unterstützt. | Bei UDP sind Quell-IP und Inhalt fälschbar (Spoofing); die Absender-Allowlist verhindert Logzeilen von Dritten, authentifiziert bei Netznähe (ARP-Spoofing, Relays) aber nicht sicher. |
| Docker-/Kubernetes-Logs werden nur von lokal konfigurierten Containern/Pods gelesen; IPs werden wie bei Dateilogs nur aus verankerten Feldern extrahiert. | Container-Logs enthalten oft angreiferkontrollierten Inhalt. |

Bekannte Restrisiken (nicht vollständig lösbar, nur mitigiert): Angreifer hinter derselben NAT/CGNAT wie ein Opfer; Angreifer, die kompromittierte Hosts betreiben und damit *legitime* Signale erzeugen; Botnetze mit vielen echten IPs. Mitigation durch Diversität, TTL und Präfix-Behandlung (5.7).

### 5.2 Signal-Integrität und Herkunft

| Mechanismus | Beschreibung |
|---|---|
| Client-Signatur | Jeder Batch ist mit dem hybriden Schlüssel des Clients (Ed25519 + ML-DSA-65) signiert; beide Teilsignaturen müssen gegen den registrierten hybriden Public Key verifizieren. |
| Master-Signatur | Jede vom Master ausgegebene Decision/jedes weitergeleitete Aggregat wird mit dem hybriden Master-Schlüssel signiert und enthält `origin_master_id`. |
| Herkunftskette | Kryptografisch gebunden: Der Ursprungs-Master signiert die Aussage selbst (hybride Origin-Signatur bleibt unverändert erhalten). Jeder weiterleitende Hop hängt seine ID an und signiert (hybrid) den Hash der empfangenen Nachricht inkl. bisheriger Kette. Empfänger verwerfen Nachrichten, deren Kette nicht lückenlos verifizierbar ist oder die das Hop-Limit (5.7, Weiterleitungsbegrenzung) überschreiten (Loop-Schutz). |
| Replay-Schutz | Client-Signale: `signal_id` (UUIDv7) + `observed_at`; Signale außerhalb eines Zeitfensters (z. B. ± 10 min) oder mit bekannter ID werden verworfen. Master-Nachrichten: Jede Master-zu-Master-Nachricht trägt eine pro Absender monoton steigende Sequenznummer und ein Gültigkeitsfenster, beides von der hybriden Signatur abgedeckt; Empfänger persistieren die zuletzt gesehene Sequenznummer pro Peer und verwerfen ältere oder doppelte Nachrichten. Der Replay-Zustand (letzte Sequenznummer, gesehene IDs) wird erst nach erfolgreicher Signaturprüfung aktualisiert (siehe Prüfreihenfolge). |
| Prüfreihenfolge | Feste Reihenfolge, teure Prüfungen zuletzt: (a) Verbindung mit `receive_mode = none` (5.7): eingehende Decisions/Signale sofort verwerfen und als Audit-/Metrik-Ereignis zählen, ohne weitere Prüfung; sonst Identität/Status aus mTLS und Kanalbindung (nur `active`, nicht gesperrt); (b) Rate-Limit und Größen-Limit (5.5) sowie Hop-Limit (5.7, Weiterleitungsbegrenzung); (c) Replay-Prüfung (Sequenznummer/ID, siehe Zeile Replay-Schutz), nur lesend: geprüft wird lediglich, dass die Nachricht nicht älter oder doppelt ist, der Replay-Zustand wird hier nicht verändert; (d) erst dann Signaturprüfung: zuerst die günstige Ed25519-Teilsignatur, dann ML-DSA-65, beide müssen gültig sein; erst nach erfolgreicher Signaturprüfung wird der Replay-Zustand (letzte Sequenznummer, gesehene IDs) aktualisiert, damit gefälschte Nachrichten ihn nicht verfälschen können; (e) fachliche Verarbeitung. Nachrichten, die eine frühere Stufe nicht bestehen, werden verworfen, ohne spätere Stufen auszuführen. Das Prüfkosten-Budget (5.5) begrenzt die Anzahl der Signaturprüfungen je Verbindung. |
| Schlüsselverzeichnis | Origin-Signaturen nicht benachbarter Ursprungs-Master werden gegen das hybrid signierte Schlüsselverzeichnis des Community-Masters geprüft (2.4); Pinning gilt nur bilateral. Bei Föderation gilt das Verzeichnis des jeweils aufnehmenden Community-Masters, bezogen über die gepinnten Community-Peers; kleine Master beziehen es unverändert über den Access-Master und prüfen es gegen den beim Join gepinnten Community-Master-Schlüssel (2.12). Ursprünge, die nicht im Verzeichnis stehen oder nicht `active` sind, werden verworfen. |
| Enrollment | Neue Clients (und Bouncer) registrieren sich mit einem Token (hohe Entropie, einmalig, an **genau eine Zone** und Ablaufzeit gebunden); die Zone wird dadurch fest zugeordnet. Bei der Registrierung wird der hybride Public Key (Ed25519 + ML-DSA-65) des Clients/Bouncers hinterlegt. Enrollment nur über TLS mit Server-Authentifizierung (Client pinnt die Master-CA; TLS 1.3 nur mit X25519MLKEM768); der Enrollment-Endpunkt ist streng rate-limitiert (`governor`). Der Token enthält (analog 2.12, dort zusätzlich der Community-Master-Schlüssel) die Fingerprints der Master-CA und des hybriden Master-Schlüssels (Ed25519 + ML-DSA-65) und wird out-of-band übertragen (Admin kopiert ihn auf den Host bzw. in die Konfiguration). Da die CA-Pin-Authentifizierung klassisch ist, führt der Master bereits beim Enrollment die hybride Kanalbindung (Abschnitt 3) aus; der Client verifiziert sie gegen den Fingerprint aus dem Token und pinnt erst dann den hybriden Master-Schlüssel; bei abweichendem Fingerprint oder ungültiger Bindung bricht er ab. Rotation des hybriden Master-Schlüssels: Der neue Schlüssel wird vom alten hybrid signiert angekündigt (Key-Rollover); Clients, Bouncer und Peers akzeptieren ihn nur so. |
| Client-Freigabe | Nach dem Enrollment ist ein Client `pending`; seine Signale zählen nicht. Erst nach Freigabe durch einen `operator`/`admin` der Zone des Clients oder master-weit (CLI, REST-API oder Webpanel) wird er `active`. Clients und Bouncer im Status `pending` oder `suspended` erhalten keinen Blocklisten-Stream; ihre Signale werden vor jeder weiteren Verarbeitung verworfen. Clients können `suspended` (Signale werden verworfen, Verbindung abgelehnt, laufende Streams werden aktiv beendet) oder entfernt werden (laufende Streams ebenfalls aktiv beendet); bei Entfernung landen Zertifikat und Schlüssel auf der Sperrliste (2.3). |

### 5.3 Schwellwerte: Diversität statt Menge

Der Master berechnet pro IP (bzw. Präfix) einen Score aus gewichteten, *unabhängigen* Beobachtungen.

| Element | Regel |
|---|---|
| Szenario-Gewicht | Jedes Szenario hat ein Basisgewicht `w_s` (z. B. SSH-Bruteforce niedrig-mittel, bekannte Exploit-Signatur hoch). |
| Diversität | Zählt werden **verschiedene Clients/Hosts**, mit Sättigung: der Beitrag eines Clients ist begrenzt (`min(count, cap)`); zusätzliche Meldungen desselben Clients erhöhen den Score kaum. |
| Mindest-Quorum lokal | Eine Decision benötigt Meldungen von mindestens `k` verschiedenen Clients; `k` skaliert mit der Zonengröße (Standard z. B. 2–3 bei ausreichend großen Zonen). Bei kleinen Zonen ist `k = 1` zulässig; solche Decisions tragen `shareable = false` und verlassen die Zone nie. **Zonengröße** = Anzahl der Clients im Status `active`, unabhängig von Online-Status und letztem Kontakt (`pending`/`suspended` zählen nicht); Verbindungsabbrüche oder Flooding können `k` daher nicht senken. `k` wird über konfigurierbare Stufen der Zonengröße mit Hysterese abgeleitet (kein Flattern bei kleinen Schwankungen). Ändert sich `k` (Größenwechsel oder Policy-Änderung), bewertet der Master bestehende Decisions neu, die nur mit dem niedrigeren `k` entstanden sind; erfüllen sie das neue `k` nicht, laufen sie ab bzw. werden zurückgezogen. Ein höheres `shareable` bzw. der Wegfall von `single_source` entsteht nur durch Neubewertung mit vollem Quorum, nie durch Ändern von `k`. Änderungen der Zonen-Policy (`k`, Stufen) landen im Audit-Log (5.9). Ausnahme Access-Master (2.12, 5.8): Mindest-`k` von mindestens zwei unabhängigen Accounts für ein Quorum ohne `single_source`; darunter gehen Meldungen bei `send_enabled` nur mit `single_source = true` hinaus, nicht `shareable = false` (der Access-Master dient als Aggregator). |
| Ausgehende Nachrichten (Decisions, Signale, Aggregate) | Eine Nachricht, die das volle Diversitäts-Quorum der Zone erfüllt, geht normal an Peers/Community. Erfüllt sie es nicht, geht sie nur bei `send_enabled = true` hinaus und ausschließlich mit `single_source = true`; Decisions mit `shareable = false` gehen gar nicht hinaus. `shareable` und `single_source` leitet allein der Master aus der Quorum-Berechnung ab; sie sind nicht manuell setzbar und von der Origin-Signatur abgedeckt (6.2). Manuelle Blocks haben kein Quorum: Breite Admin-Blocks (`override_class = admin_wide`) sind immer `shareable = false` und verlassen den Master nie; manuelle Blocks bis /24 bzw. /64 gehen nur bei `send_enabled = true` und nur mit `single_source = true` hinaus. |
| Zeitfenster | Beobachtungen müssen innerhalb eines Fensters liegen (z. B. mehrere Minuten bis Stunden) *und* über mindestens eine Mindestspanne verteilt sein, damit ein Burst eines Angreifers (oder einer kompromittierten Quelle) nicht sofort greift. |
| Trust-Gewichtung | Beitrag = `w_s * trust(client)`; siehe 5.4. |
| Schwelle | `score >= T_local` → Decision (TTL). Schwelle ist je Zone/Szenario konfigurierbar. |

Skizze der Bewertung (nicht normativ):

```
score(ip) = decay( Σ_{clients c} min( cap, Σ_{signals s of c} w_scenario(s) ) * trust(c) )
decision  = score >= T  AND  distinct_clients >= k  AND  not allowlisted(ip)
```

### 5.4 Reputation und Trust

| Objekt | Mechanismus |
|---|---|
| Client | Startet mit niedrigem `trust` (z. B. 0,1). Steigt langsam mit nachträglich „bestätigten“ Signalen (andere unabhängige Clients melden dieselbe IP später), sinkt bei widerlegten/allowlist-getroffenen Signalen. Obergrenze, damit kein Client allein entscheiden kann. Für den Trust-Zuwachs zählen nur Bestätigungen aus einem anderen Subnetz (anderes /24 bei IPv4, /48 bei IPv6) **oder** anderen ASN als der bestätigte Client. Eine strengere Einstellung, die beides verlangt (`require_both`), lehnt die Policy-Validierung ab, da es keine ASN-Quelle gibt. Bestätigungen von einem anderen Betreiber (andere `operator_id`) zählen stärker, gedeckelt pro bestätigender Quelle; Bestätigungen aus einer anderen Zone desselben Betreibers zählen wie innerhalb der Zone. Trust wächst auch in Ein-Betreiber-Zonen, sofern die Clients in verschiedenen Subnetzen liegen; gegenseitige Bestätigungen aus demselben Subnetz/ASN bringen keinen Trust. |
| Trust-Zuwachs | Pro Zeitraum gedeckelt (maximaler Anstieg pro Zeiteinheit, konfigurierbar). Nach Anomalien (Fehlalarm, Rate-Limit-Verstoß) gilt eine Sperrfrist (konfigurierbar), in der der Trust nicht steigen kann. |
| Peer-Master | Eigene Trust-Stufe je Peer (z. B. `untrusted` / `observer` / `trusted` / `core`), manuell vergeben (Operator-Entscheidung) und automatisch angepasst (Bestätigungs- vs. Fehlalarm-Quote). |
| Neue Teilnehmer | Gewicht niedrig; Signale neuer Teilnehmer allein können keine Decision auslösen (Sybil-Schutz: viele neue Identitäten ≠ viele unabhängige Beobachter). Neue Sub-Master werden auf Community-Ebene per Vouching durch einen bestehenden Teilnehmer und Freigabe durch den Community-Betreiber (vergibt die `operator_id`) aufgenommen und starten mit niedrigem Trust. Self-Service-Aufnahme gibt es nur bei einem Access-Master (Login, Enrollment-Token, niedriger Start-Trust, keine manuelle Freigabe; 2.12), nicht direkt bei Community-Mastern. |
| Sybil-Bremse | Pro Zone/Operator begrenzte Zahl von Client-Identitäten mit Stimmgewicht; Diversität wird zusätzlich über Subnetz/ASN der *Clients* (nicht der gemeldeten IP) bewertet. Auf Community-Ebene gilt dasselbe für Sub-Master: pro `operator_id` höchstens eine Stimme im Quorum, unabhängig von der Anzahl seiner Sub-Master. Beim Access-Master gilt sie sinngemäß pro Account (`account_id`): begrenzte, konfigurierbare Zahl registrierter Master-Schlüssel mit Stimmgewicht je Account (beim Join erzwungen, 2.12); Diversität zusätzlich über ASN/Subnetz der kleinen Setups. Ein Access-Master nutzt die `operator_id` seines Betreibers und zählt gegenüber der Community nicht pro Account; Sub-Master und Access-Master desselben Betreibers zusammen eine Stimme. |
| Missbrauchserkennung | Client mit auffälliger Fehlalarmrate (viele Signale auf Allowlist-/Gegenbeispiel-IPs) wird automatisch herabgestuft und alarmiert. |

### 5.5 Rate-Limits, Dedup, Allowlists

| Maßnahme | Details |
|---|---|
| Rate-Limits | `governor` pro Client-ID und pro Peer-ID (Signale/min, Batchgröße, Anzahl distinct IPs/min). Überschreitung → Drosselung, Trust-Abzug, Audit-Event. |
| Prüfkosten-Budget | Je Verbindung begrenzt ein Budget die Anzahl der Signaturprüfungen pro Zeit (zusätzlich zu den nachrichtenbasierten Rate-Limits; Reihenfolge der Prüfungen: 5.2, Prüfreihenfolge). Wiederholt ungültige Signaturen → Drosselung, Trust-Abzug, Audit-Event. |
| Deduplizierung | Schlüssel `(client_id, ip, scenario, fenster)` mit `moka`/DB; Mehrfachmeldungen zählen nur begrenzt. Bei IPv6 ist die Zählung pro Szenario konfigurierbar, standardmäßig pro /64 statt pro Einzeladresse; betrifft die Zählung/Speicherung. Ob eine Einzeladresse oder das /64 gesperrt wird, legt das Szenario fest (siehe „Präfix-Aggregation"). |
| Harte Obergrenzen | Konfigurierbare Maxima für Einträge pro Zone/Client/Szenario im Store, für Einträge im nftables-Set des Clients, für Streams pro Master-Instanz und für Snapshot-/Delta-Größe. Bei Überschreitung werden Einträge mit niedrigstem Score bzw. kürzester Rest-TTL verdrängt und ein Alarm/Audit-Event ausgelöst. |
| Eingebaute Allowlist | Private/reservierte Netze (RFC 1918, Loopback, Link-Local, ULA, Multicast, Dokumentationsnetze), IANA-Spezialnetze. Werden *nie* signalisiert oder gesperrt. |
| Konfigurierbare Allowlist | Eigene Infrastruktur und Ausgangs-IPs, Kunden-IPs, VPN-Gateways, Monitoring. Pro Zone und global pro Master, per Admin-API. |
| Bekannte Dienste | Listen für CDNs und verifizierte Suchmaschinen-Crawler: automatisch publizierte Herstellerlisten plus Verifikation von Crawlern per Reverse-DNS + Forward-DNS (`hickory-resolver`). Externe Listen nur über HTTPS mit Server-Zertifikatsprüfung; große Änderungen gegenüber dem letzten Stand (Schwelle konfigurierbar) werden nicht automatisch übernommen, sondern erfordern Operator-Bestätigung; DNS-Verifikation über validierenden Resolver (DNSSEC, wo verfügbar). |
| Schutz eigener IPs | Master verwirft Decisions (eingehend von Peers/Community), die IPs der **eigenen** Allowlist (global und der betroffenen Zone) oder der eigenen Clients **im Status `active`** (nur derselben Zone; `pending`/`suspended` zählen nicht) betreffen. Zonenübergreifend gilt nur die globale Allowlist. Betreffen Decisions oder lokale Signale die IP eines eigenen `active` Clients (insbesondere Signale aus einer anderen Zone), erzeugt der Master ein Audit-Event und einen Alarm, damit ein Operator entscheidet. Zusätzlich schließt der Master die Endpunkte aller konfigurierten Peers/Community-Master und die Admin-/Management-Netze automatisch von Decisions aus. Der Client wendet zusätzlich eine lokale Allowlist beim Durchsetzen an, auch bei lokalen Sofortsperren (Defense in Depth). |
| Präfix-Aggregation | Aggregation auf /24 (IPv4) bzw. /64 (IPv6) nur bei vielen Einzel-IPs im selben Präfix **und** erhöhter Schwelle; nie automatische Sperre größerer Netze. Bei IPv6 legt das Szenario fest, ob eine Einzeladresse oder das /64 gesperrt wird. |
| Lokale Sofortsperre | „Eindeutig" heißt: Das Szenario ist als eindeutig markiert **und** das Ereignis stammt aus einem abgeschlossenen TCP-Handshake **und** die IP stammt aus einem authentifizierten/strukturierten Feld einer lokalen, rechtegeprüften Quelle (Dateien/journald des Hosts). Syslog-Empfang und Container-Logs lösen keine lokale Sofortsperre aus, es sei denn, Syslog läuft über TLS mit Client-Zertifikat des Absenders. Pro IP ist die Zahl lokaler Sofortsperren pro Zeitraum begrenzt (konfigurierbar); danach erfolgt nur noch die Meldung an den Master. Allow-Overrides des Masters und Allowlist-Änderungen entfernen bestehende lokale Sofortsperren sofort. TTL kurz und gedeckelt; Eintrag zählt gegen die harten Obergrenzen des Client-Sets. Nie Weitergabe an andere Clients/Peers; der Master bewertet das parallel gemeldete Signal regulär (Quorum, Trust). Der Client kann sich damit nur selbst schützen und keine anderen Teilnehmer beeinflussen. |
| Dry-Run | Pro Client bzw. Bouncer, pro Zone und pro Master (`dry_run`); wirksam ist die Oder-Verknüpfung aus Master-global, Zonen-Schalter, Master-Client-/Bouncer-Schalter und lokalem Schalter. Bereits gesetzte Sperren bleiben beim Eintritt bestehen und laufen per TTL aus. Der Master-Schalter je Bouncer gilt nur für registrierte Remote-Bouncer; Bouncer-Agents und Pull-Konsumenten haben keinen (2.10). Optional befristbar: beim Einschalten kann ein Ablaufzeitpunkt gesetzt werden (Teil der signierten Steuerinformation bzw. lokal; geprüft gegen monotone Zeit bzw. signierte Master-Zeit), danach wird wieder durchgesetzt (Initial-Abgleich wie beim Verlassen; ohne gültigen aktuellen Snapshot der zuletzt gültig signierte Stand mit noch nicht abgelaufener TTL, Alarm); ohne Frist unbegrenzt mit periodischem Alarm, optional mit konfigurierbarer Höchstdauer ohne Verlängerung (Standard: aus). Ablauf von `valid_until` bei nicht erreichbarem Master beendet den Dry-Run nicht (Alarm, Abgrenzung 2.2). Signale und Decisions aus Dry-Run-Setups werden normal an Peers/Community weitergegeben und zählen voll. Signale, Bewertung, Decisions, Verteilung und alle Prüfungen (Signatur, Never-Block, Allowlist, Präfix-Grenzen, Obergrenzen) laufen unverändert; nur der Enforcer setzt keine neuen Sperren, auch keine lokalen Sofortsperren; Entfernungen (Allow-Overrides, Allowlist-Änderungen, TTL-Ablauf) führt er weiterhin aus. Sperren, die erfolgt wären, und abgelehnte Einträge werden als „würde sperren“ bzw. „würde abgelehnt“ protokolliert (Log, Metrik, Webpanel-Statistik; 2.7, 2.11). Beim Verlassen (auch durch Fristablauf; sowie bei Neustart/Erstsynchronisation) übernimmt der Enforcer den gültig signierten Snapshot als Initial-Abgleich: harte Obergrenzen und Präfix-/Überlappungsprüfungen gelten weiter, die Ratenbegrenzung des Enforcers gilt dafür nicht; Einträge über der Obergrenze werden nach der Verdrängungsregel (siehe „Harte Obergrenzen“) behandelt. Lokale Sofortsperren aus der Dry-Run-Zeit werden nicht nachgeholt. |

### 5.6 TTL, Decay, Overrides

| Mechanismus | Beschreibung |
|---|---|
| TTL | Jede Decision hat `expires_at`. Keine permanenten automatischen Sperren. |
| Exponentieller Backoff | Wiederholungstäter: Dauer verdoppelt sich je erneuter Decision (z. B. 1 h → 4 h → 16 h → …) bis zu einem konfigurierten Maximum. |
| Score-Decay | Scores zerfallen exponentiell (Halbwertszeit je Szenario); alte Beobachtungen verlieren Gewicht. |
| Manueller Override | Operator kann Unblock (Allow-Decision mit Vorrang) oder Block setzen. Manuelle Blocks sind für `operator` auf dieselbe Präfixgrenze wie automatische Decisions begrenzt (/24 bzw. /64, 5.5 „Präfix-Aggregation“); `admin` darf breitere Präfixe setzen (`override_class = admin_wide`), nur mit Audit-Eintrag (`audit_id`), Pflicht-Begründung, TTL-Pflicht (mit Deckel), absoluter Untergrenze (Standard /16 bzw. /32, nur enger konfigurierbar) und konfigurierbarer Obergrenze für die Anzahl breiter Blocks (2.2). Never-Block und Allowlist gelten immer: Der Master prüft manuelle Blocks schon beim Anlegen gegen globale/zonale Allowlist und Never-Block-Angaben und zeigt dem Admin die ausgeschnittenen Bereiche an; der Enforcer schneidet die Lücke aus (2.2) und meldet Zerlegungen/Ablehnungen an den Master. Breite Admin-Blocks werden nie an Peers/Community weitergegeben (5.3). Overrides werden **als eigene Decision-Art** versioniert und propagiert (Clients, Peers). |
| Unblock-Propagation | Allow-Overrides werden an Clients per Delta verteilt (Remove) und an Peers als Gegenmeldung (hybrid signiert), mit Wirkung auf deren Bewertung, nicht als Befehl. Gegenmeldungen von Peers wirken trust-gewichtet auf die eigene Bewertung, unterliegen den Quellen-Limits (5.7) und einem Rate-Limit; allein heben sie eine lokale oder fremde Decision nicht auf. |
| Revocation | Decision-Rücknahme durch den Ursprungsmaster wird hybrid signiert verbreitet; Empfänger entscheiden nach eigener Policy. Die Revocation ist an `decision_id` und `version` gebunden und hebt nur genau diese Version auf (nicht neuere Decisions für dieselbe IP). |

### 5.7 Lokale Entscheidungshoheit und Peer-Bewertung

| Regel | Beschreibung |
|---|---|
| Eigene Policy | Jeder Master hat Policy: eigene Schwelle `T_peer`, Mindest-Trust-Stufe je Absender, erlaubte Szenarien, maximale TTL für fremde Decisions. Fremde Decisions mit Zielpräfix breiter als /24 (IPv4) bzw. /64 (IPv6) werden grundsätzlich abgelehnt. |
| Quellen-Limits und Not-Aus | Pro Peer/Community-Quelle konfigurierbare Obergrenzen für neue übernommene Decisions pro Zeiteinheit und für die insgesamt abgedeckte Adressmenge; bei Überschreitung werden weitere Decisions dieser Quelle nicht übernommen und ein Alarm ausgelöst. Die Limits und die harten Obergrenzen (5.5) gelten ebenso für `observe`-Decisions (Anzahl, abgedeckte Adressmenge, Speicherdauer/TTL); bei Überschreitung werden weitere verworfen und ein Alarm ausgelöst. Per Admin-API kann ein Operator eine Quelle sofort deaktivieren; alle von ihr übernommenen Decisions (erkennbar an `source`/`origin_master_id`) werden dann zurückgezogen. |
| Fremdsignale als Eingabe | Von Peers empfangene Aggregate fließen mit `trust(peer)`-Gewicht in den eigenen Score ein; sie sind **keine** direkten Blockbefehle. |
| Quorum auf Peer-Ebene | Fremde Decision wird erst übernommen, wenn Summe aus gewichteten Peer-Meldungen **und** optional lokalen Beobachtungen `T_peer` erreicht und mindestens `k_peer` unabhängige Peers/Origin-Master beteiligt sind. Gezählt werden ausschließlich kryptografisch verifizierte Origin-Signaturen: Master desselben Betreibers zählen zusammen als eine Stimme, sofern für den Origin-Master eine `operator_id` bekannt ist (Schlüsselverzeichnis, 2.4); ohne bekannte `operator_id` (rein bilaterale Peers) zählt bewusst eine Stimme pro `origin_master_id`, weshalb solche Peers manuell vertraut werden (Trust-Stufe, 5.4). Je IP und Zeitfenster, Dedup-Schlüssel `(operator_id bzw. origin_master_id, ip, window)`, unabhängig vom Weiterleitungsweg – nie anhand der gemeldeten Kette. Beiträge mit `single_source = true` zählen nur mit konfigurierbarem Minimalgewicht; das Quorum muss mindestens `k_peer` Beiträge ohne `single_source` enthalten, auch eine Summe nur aus Einzelquellen genügt nie. |
| Mehrstufigkeit | Fremde Decisions werden getrennt von lokalen gespeichert (`source = local|peer|community`), damit Herkunft, Auditierbarkeit und selektives Widerrufen möglich bleiben. Über `receive_mode = observe` empfangene Decisions werden zusätzlich lokal als nicht durchgesetzt markiert: sie werden gespeichert und in Statistik/Webpanel angezeigt, aber nie an Clients/Bouncer/Peers verteilt und nie durchgesetzt. |
| Sende-/Empfangsmodus pro Quelle | Pro Peer- und Community-Verbindung getrennt einstellbar: Senden (`send_enabled`: ja/nein) und Empfangen (`receive_mode`): `apply` (anwenden/durchsetzen nach eigener Policy wie bisher), `observe` (empfangen, gespeichert, in Statistik/Webpanel sichtbar, nie verteilt, nicht durchgesetzt) oder `none` (nicht abonniert). Bei `none` werden dennoch eingehende Decisions/Signale dieser Verbindung (die Gegenseite kann im bidirektionalen Stream pushen) sofort verworfen (Prüfreihenfolge 5.2, Stufe (a), ohne weitere Prüfung) und als Audit-/Metrik-Ereignis gezählt. „Share-only" ist eine Voreinstellung: Senden = ja, Empfangen = `none` oder `observe`. Der Empfangsmodus einer Verbindung ist nicht `action = observe` (Canary, 6.2). Alle Schutzmechanismen (Vouching, `operator_id`, Quorum, Signaturen, Rate-Limits, Quellen-Limits) gelten unverändert; das Senden folgt der Regel für ausgehende Nachrichten (5.3: ohne volles Quorum nur als `single_source = true`, `shareable = false` nie) und den Datenschutzregeln (5.10). |
| Verteilung | Eigene, bestätigte Decisions gehen an alle Clients der jeweiligen Zone; Weitergabe an Peers nach Policy (z. B. nur lokale Decisions oder nur ab Mindestscore), jedoch nur nach der Regel für ausgehende Nachrichten (5.3): volles Diversitäts-Quorum normal, sonst nur als `single_source = true`, `shareable = false` nie. Datenumfang: 5.10. |
| Weiterleitungsbegrenzung | Peer-Decisions werden nur eingeschränkt (TTL-Deckelung, Hop-Limit) weitergeleitet, um Verstärkung/Lawinen zu verhindern. Einzige Definitionsstelle des Hop-Limits: konfigurierbares maximales Hop-Limit; Nachrichten darüber werden verworfen (Prüfreihenfolge 5.2, Stufe (b)). Verweise in 5.2, 6.2 und 6.6 zeigen hierher. |

### 5.8 Canary und Konsens auf Community-Ebene

| Mechanismus | Beschreibung |
|---|---|
| Unabhängigkeits-Quorum | Eine globale Decision entsteht nur, wenn mindestens `k_c` **unabhängige** Sub-Master (verschiedene `operator_id` als Pflicht; ASN-Vielfalt ist kein Pflichtkriterium, sie erhöht nur das Gewicht, pro Stimme gedeckelt und konfigurierbar, und nur für ASNs, die der Empfänger selbst aus der Verbindungs-IP bzw. verifizierten Origin-Daten ableitet) die IP gemeldet haben. Gezählt werden nur verifizierte Origin-Signaturen (Dedup `(origin_master_id, ip, window)`, unabhängig vom Weiterleitungsweg, nie anhand der gemeldeten Liste). Mindestens `k_c` der Beiträge müssen ohne `single_source` sein; Einzelquellen (`single_source = true`) zählen nur mit Minimalgewicht, auch in Summe nie allein als Quorum. |
| Gewichtung | Sub-Master mit höherem Trust zählen mehr; neue zählen wenig; kein Sub-Master kann allein ein Quorum bilden. Einzelquellen (`single_source = true`) zählen nur mit konfigurierbarem Minimalgewicht. Share-only-Teilnehmer (Empfangsmodus `none`/`observe`) haben dasselbe Gewicht wie andere; Trust hängt nur von Bestätigungs-/Fehlalarmquote ab, nicht davon, ob jemand Listen anwendet. |
| Canary-Stufe | Neue globale Decisions werden zuerst als `observe`/`canary` an eine kleine, freiwillige Teilmenge verteilt; Rückmeldung (Fehlalarme, Allowlist-Treffer) entscheidet über volle Verteilung. |
| Gegen-Evidenz | Sub-Master können Einsprüche (`dispute`) melden („legitimer Traffic dieser IP“); ein einzelner Einspruch markiert die Decision und pausiert die weitere Verteilung nur zeitlich begrenzt (konfigurierbar). Dauerhaft senken bzw. zurückziehen nur bei einem eigenen Dispute-Quorum (unabhängige `operator_id`, verifizierte Origin-Signaturen, Trust-gewichtet, analog Unabhängigkeits-Quorum). Disputes sind pro `operator_id` rate-limitiert und fließen in deren Trust ein; Disputes, die sich später als falsch erweisen, senken den Trust. |
| Verteilungsregel | Community-Decisions sind immer nur **Vorschläge** mit Konfidenz und TTL, keine Pflicht-Liste; Sub-Master übernehmen nach eigener Policy (5.7). |
| Access-Master | Ein Access-Master bildet zuerst ein eigenes Diversitäts-Quorum über verschiedene Accounts (ASNs/Subnetze erhöhen nur das Gewicht), mit denselben Regeln wie in 5.3 bis 5.5 und 5.7 (kleine Setups wie Clients einer Zone; Zähleinheit ist der Account, Zonengröße die Anzahl `active` Accounts; das `single_source`-Flag kleiner Master schließt dort nicht vom Quorum aus). Mindest-`k` mindestens zwei unabhängige Accounts für ein Quorum ohne `single_source`; darunter gehen Meldungen bei `send_enabled` nur mit `single_source = true` hinaus (Ausnahme von `k = 1` → `shareable = false`, 5.3). Erst das Quorum-Ergebnis meldet er ohne `single_source` mit der `operator_id` seines Betreibers und Origin-Signatur an die Community, mit signiertem Evidenzfeld (Anzahl unabhängiger Accounts und ASNs/Subnetze, auf denen das Quorum beruht), nach dem die Community gewichten kann; Beiträge unterhalb des Quorums gehen nur als `single_source`; dort zählt er wie jeder Sub-Master, Meldungen von Sub-Master und Access-Master eines Betreibers zusammen eine Stimme pro `operator_id`. Einschränkung: Die Angaben sind Selbstauskunft des Access-Masters und nur über Trust/Fehlalarmquote seines Betreibers abgesichert; die gemeldete ASN-Zahl wird angezeigt/geloggt, fließt aber nicht in den ASN-Bonus ein (nur selbst abgeleitete ASNs, gedeckelt pro Stimme). Die Community-Aufnahme selbst bleibt Vouching (5.4). |
| Schutz vor Abschneiden | Community-Master verteilen keine IPs aus eigener Allowlist (Suchmaschinen, CDNs, Rootserver, große Cloud-Resolver). |

### 5.9 Admin-Zugriff, Rollen und Sessions

| Mechanismus | Beschreibung |
|---|---|
| Rollen | `viewer` (nur lesen), `operator` (Decisions/Overrides, Client-Freigabe), `admin` (Peers, Zonen, Konfiguration, Benutzer). Jede Rollenzuweisung gilt für einen Geltungsbereich: eine Zone (z. B. `operator@zone-a`) oder master-weit (Betreiber). Zonenbezogene Rollen sehen und ändern nur Daten ihrer Zone(n): Clients, Freigaben, Overrides, Zonen-Policy, Dry-Run-Status ihrer Clients und Bouncer, Dry-Run-Schalter ihrer Zone, Statistiken (keine master-weiten Trust-Werte anderer Zonen/Peers) und Audit-Einträge ihrer Zone. Dry-Run-Alarme (periodisch, abgelaufenes `valid_until` ohne erreichbaren Master) gehen zusätzlich immer an master-weite `admin`/Betreiber, nicht nur an die Zone. Master-weite Konfiguration (Peers, Community-Verbindungen, Master-Dry-Run (der Zonen-Schalter liegt beim `admin` der Zone bzw. master-weit), Benutzerverwaltung, globale Allowlist) bleibt master-weiten `admin`s vorbehalten. Jeder Endpunkt der Admin-API ist einer Mindestrolle und einem Geltungsbereich zugeordnet und prüft beides serverseitig; Panel, CLI und REST nutzen dieselbe Prüfung. Ablehnungsgründe mit konkreten IPs (Never-Block/Allowlist, Dry-Run-Statistik) sind erst ab `operator` sichtbar; `viewer` sieht nur aggregierte Zähler. Access-Accounts (2.12, 6.7) sind eine master-weite Ressource: Sperren, Entfernen und Freigabe von Neuregistrierungen nur durch master-weite `admin`; `viewer`/`operator` sehen `login_identity` nur maskiert. |
| Lokale Benutzer | Passwort (Hash mit `argon2`, Argon2id) + TOTP (`totp-rs`); gedacht für kleine Setups. |
| OIDC (optional) | `openidconnect` mit Authorization Code + PKCE. |
| CLI/Skripte | API-Tokens (≥ 256 Bit Zufall, `blake3`-Hash gespeichert, konstantzeitiger Vergleich), an Rolle und Geltungsbereich gebunden, mit Ablaufdatum. |
| Browser-Sessions | Cookies `HttpOnly`, `Secure`, `SameSite=Strict` plus CSRF-Schutz. |
| Origin/CORS | CORS mit Credentials nur für explizit konfigurierte Origins derselben Site (gleiche registrierbare Domain); Cross-Site-Betrieb wird nicht unterstützt (`SameSite=None` nicht zulässig). Die API prüft bei schreibenden Anfragen den `Origin`-Header gegen diese Liste und lehnt abweichende ab. |
| Webpanel-Härtung | Strikte Content-Security-Policy (kein Inline-Script, `frame-ancestors 'none'`), ausgeliefert durch den Reverse-Proxy (2.11). |
| Fremde Strings | Strings aus Peers, Community und Clients (Szenarionamen, Peer-IDs, `scenarios`) werden serverseitig gegen ein erlaubtes Zeichen- und Längenschema validiert und im Frontend ausschließlich als Text gerendert (kein `dangerouslySetInnerHTML`). |
| Login-Schutz | Rate-Limit und Backoff für Logins pro Konto und pro echter Client-IP; die Client-IP stammt aus `X-Forwarded-For` nur vom konfigurierten vertrauten Reverse-Proxy (gleiche Regeln wie 5.1). Nach Fehlversuchen temporäre Kontosperre bzw. steigender Backoff. |
| Audit | Alle schreibenden Operationen (inkl. Client-Freigabe/Sperre, Benutzer-, Rollen- und Peer-Änderungen sowie Wechsel in bzw. aus dem Dry-Run) landen in `audit_events`. Der Dry-Run-Wechsel (Client, Bouncer, Zone oder Master, auch Setzen/Ändern des Ablaufzeitpunkts) erfordert `admin` (Zone: `admin` der Zone bzw. master-weit). |
| Netz | Admin-API standardmäßig nur Loopback/Management-Netz, TLS Pflicht (Abschnitt 3). |
| PQ | Passwörter (`argon2`) und TOTP sind symmetrisch bzw. hashbasiert und von Quantenangriffen nicht in relevanter Weise betroffen (5.11). Einschränkung: Das betrifft nur das Verfahren, nicht den Transport; der Browser-Login zum Webpanel ist nur best effort PQ-geschützt (5.11). |

### 5.10 Datenschutz und Datenminimierung

| Regel | Beschreibung |
|---|---|
| Umfang an Peers/Community | IP + Szenario + Zeit + Aggregat-Evidenz (Zähler, Zeitspannen, Anzahl Konten/Pfade; bei Access-Master-Meldungen signiert: Anzahl unabhängiger Accounts und ASNs/Subnetze des Quorums). |
| Nicht übertragen | Keine Client-IDs, keine Hostnamen, keine Rohlogs. Der Absender erscheint nur als Master-/`operator_id`-Schlüssel. |
| Rohlogs | Bleiben lokal auf dem Client. |
| Aufbewahrung | Aufbewahrungsfristen für Signale, Decisions, Statistik und Audit-Log sind konfigurierbar. |
| Access-Accounts | Nur die für Login und Benachrichtigung nötigen Daten; `login_identity` wird in Oberflächen maskiert. Die Zuordnung Account ↔ gemeldete Signale wird nur so lange gespeichert, wie sie für Quorum/Trust nötig ist (Aufbewahrung konfigurierbar). Bei Selbstlöschung werden alle Daten inkl. Zuordnungen vollständig gelöscht; bei Entfernung wegen Missbrauch bleibt nur der Sperreintrag mit Identitäts-Hash (Aufbewahrungsdauer konfigurierbar). An die Community gehen keine Account-Daten, nur das Aggregat unter der `operator_id` des Access-Masters. |
| Zonenintern | Decisions mit `shareable = false` verlassen die Zone nie. |

### 5.11 Post-Quanten-Sicherheit

| Bereich | Verfahren | Bemerkung |
|---|---|---|
| TLS-Schlüsselaustausch (eigene Pfade) | `rustls` 0.23 mit Provider `aws-lc-rs`; nur TLS 1.3; einzige Key-Exchange-Gruppe X25519MLKEM768 (hybrid) | Kein klassischer Fallback. Eigene Pfade: Client ↔ Master, Remote-Bouncer ↔ Master, Master ↔ Peer, Master ↔ Community, Community ↔ Community, kleiner Master ↔ Access-Master, Bouncer-Agent/Reverse-Proxy ↔ Pull-Endpunkt des Remote-Bouncers, CLI ↔ Admin-API, Reverse-Proxy (Webpanel) ↔ Admin-API. Das Feature `prefer-post-quantum` genügt nicht (klassischer Fallback bliebe); der Crypto-Provider wird auf die eine Gruppe beschränkt. |
| Symmetrische Verfahren | Nur `TLS_AES_256_GCM_SHA384` und `TLS_CHACHA20_POLY1305_SHA256` | 256-Bit-Schlüssel, da Grover die effektive Stärke symmetrischer Schlüssel halbiert. |
| Zertifikate | Klassisch (Ed25519, `rcgen`), interne CA pro Master | Kein Rust-Crate unterstützt hybride X.509-Zertifikate; Zertifikate allein sind daher nicht PQ-geschützt. |
| Hybride Kanalbindung | Direkt nach dem Handshake, vor allen Anwendungsdaten: jede Seite signiert mit ihrem hybriden Schlüssel (Ed25519 + ML-DSA-65) eine kanonische Struktur aus Label `swarmblock-channel-binding-v1`, eigener Rolle/Richtung (`initiator`/`responder`), Key-IDs beider Seiten (Hash der hybriden Public Keys), Fingerprints beider TLS-Zertifikate, Protokollversion und TLS-Exporter-Wert (gleiches Label als Exporter-Label) | Beide Teilsignaturen müssen gültig sein, sonst Abbruch der Verbindung. Jede Seite lehnt die Gegenseite ab, wenn diese die eigene Rolle verwendet (Reflection-Schutz); Label, Rolle, Identitäten und Version trennen die Domäne gegen Cross-Protocol-Wiederverwendung. Die Prüfung erfolgt gegen den beim Enrollment registrierten bzw. bei Peers gepinnten hybriden Schlüssel der erwarteten Identität, nie gegen einen in der Nachricht mitgelieferten. Auch das Enrollment ist so PQ-gebunden: Die Kanalbindung läuft bereits dort und wird gegen den Master-Fingerprint aus dem out-of-band übertragenen Token geprüft (5.2). TLS-Session-Resumption und 0-RTT sind auf allen eigenen Pfaden deaktiviert (sonst entfiele die frische Bindung bzw. Daten kämen vor ihr). Ein Angreifer muss Ed25519 und ML-DSA brechen. |
| Pull-Endpunkt: Token-Pfad | Schlüsselaustausch X25519MLKEM768 Pflicht (kein Fallback); Authentifizierung des Abnehmers klassisch per Token, ohne Kanalbindung; Bouncer-Agent dagegen mTLS mit hybrider Kanalbindung (registrierter hybrider Schlüssel) | Einzige Ausnahme von „eigene Pfade strikt“ (1.3): Proxy-Plugins/Provider besitzen keinen hybriden Schlüssel. PQ-KEX ist mit nginx (OpenSSL ≥ 3.5), Traefik (Go ≥ 1.24) und Envoy möglich, PQ-Authentifizierung per Kanalbindung nicht. Die Listenintegrität ist unabhängig davon durch die hybride Ende-zu-Ende-Signatur des Masters gesichert (Abschnitt 3). Pull-Tokens: eine Zone, konfigurierte Abnehmer-Netze, Ablaufdatum, Widerruf über die Sperrliste (2.3), Verwaltung durch `operator`/`admin` (2.10). |
| Signaturen auf Anwendungsebene | Hybrid (AND): Ed25519 + ML-DSA-65 (NIST-Kategorie 3), beide müssen verifizieren | Signal-Batches, Decisions (Origin-Signatur), Hop-Signaturen, Master-zu-Master-Nachrichten (Sequenznummern), Revocations, Sperrliste, Unblock-Gegenmeldungen, Szenario-Pakete, Snapshots, Community-Vorschläge. Größen: 6.6. |
| Krypto-Bibliothek | `aws-lc-rs` (TLS-Provider, ML-KEM, ML-DSA, Ed25519); `ed25519-dalek` entfällt | ML-DSA-65 über das stabile Modul `aws_lc_rs::signature` (ab `aws-lc-rs` 1.20 geprüft); kein `unstable`-Feature nötig. Version pinnen und bei Updates prüfen. C/ASM-Abhängigkeit, siehe 2.8. |
| Hashes, Tokens, Schlüsselspeicher | `blake3` (256 Bit); API-Tokens mit ≥ 256 Bit Zufall; `KeyStore`-Datei mit 256-Bit-symmetrischer Verschlüsselung | Als PQ-ausreichend gekennzeichnet. |
| Passwörter, TOTP | `argon2` (Argon2id), `totp-rs` | Symmetrisch/hashbasiert, nicht betroffen. |
| Fremdkomponenten: Infrastruktur (Pflicht) | PostgreSQL und Valkey gegen OpenSSL ≥ 3.5 gebaut, mit X25519MLKEM768 konfiguriert; NATS-Server mit Go ≥ 1.24; Reverse-Proxy des Webpanels muss X25519MLKEM768 zum Master unterstützen | `sqlx`, `async-nats` und `redis` binden clientseitig über `rustls` an und bieten nur die hybride Gruppe an; eine Verbindung zu nicht PQ-fähiger Infrastruktur schlägt fehl (Durchsetzung durch Konfiguration). Zusätzlich loggt/prüft der Master beim Start die ausgehandelte Gruppe. |
| Fremdkomponenten: Externe (best effort) | Hybride Gruppe bevorzugt, klassischer Fallback erlaubt | Browser ↔ Reverse-Proxy des Webpanels, Browser ↔ Access-Portal, Cloudflare-/AWS-/OPNsense-APIs, Downloads von Herstellerlisten und MaxMind-DB, OIDC-Provider. Einschränkung: Web-PKI-Zertifikate im Browser sind klassisch; die Authentizität dieser externen Verbindungen ist daher nicht PQ-geschützt. Prüfsummen von über denselben Kanal geladenen Dateien (Herstellerlisten, MaxMind-DB) bieten keinen Schutz gegen einen aktiven Angreifer auf diesem Kanal. Wo der Hersteller Signaturen anbietet, werden sie geprüft; sonst bleibt der Schutz bei Operator-Bestätigung großer Änderungen (5.5) und Plausibilitätsprüfungen – bekannte Einschränkung. |
| Grundsatz | Eigene Pfade strikt, Infrastruktur Pflicht, Externe best effort | Bestehende Sicherheitsmechanismen (Pinning, Sperrliste, Rate-Limits) bleiben unverändert. |

---

## 6. Datenmodell (grob)

Notation: Protobuf-nahe Feldlisten; Details werden bei der Spezifikation festgelegt.

### 6.1 Signal

| Feld | Typ | Beschreibung |
|---|---|---|
| `signal_id` | UUIDv7 | Dedup/Replay-Schutz |
| `client_id` | string | aus Zertifikat abgeleitet |
| `zone_id` | string | aus Zertifikat abgeleitet |
| `source_ip` | bytes (4/16) | gemeldete IP |
| `scenario` | string | z. B. `ssh-bruteforce` |
| `severity` | u8 | Basisschwere aus dem Szenario |
| `evidence` | struct | Zähler, Zeitspanne, Protokoll, `tcp_established: bool`, Anzahl distinct Konten/Pfade (keine Rohlogs, keine Nutzernamen). Alle Felder, auch `tcp_established`, sind Client-Angaben und vom Master nicht verifizierbar; Schutz bieten nur Diversitäts-Quorum und Trust (siehe 5.3/5.4). |
| `observed_at` | timestamp | Beobachtungszeit |
| `signature` | bytes | hybride Signatur (Ed25519 + ML-DSA-65, AND) über kanonische Serialisierung; 64 B + 3.309 B (6.6) |

### 6.2 Decision

| Feld | Typ | Beschreibung |
|---|---|---|
| `decision_id` | UUIDv7 | |
| `version` | u64 | monoton pro Zone |
| `zone_id` | string | Zone, zu der die Decision gehört (die `version` ist pro Zone) |
| `shareable` | bool | `false` bei Decisions, die nur mit reduziertem Quorum (z. B. `k = 1`) entstanden; verlassen die Zone nie. Vom Master aus der Quorum-Berechnung abgeleitet, nicht manuell setzbar, von der Origin-Signatur abgedeckt |
| `override_class` | enum | `none`, `admin_wide`; nur bei `source = manual`. `admin_wide` kennzeichnet breite Admin-Blocks (breiter als /24 bzw. /64); Teil der hybrid signierten Master-Blocklistendaten, vom Enforcer/Bouncer-Agent selbst gegen die Master-Signatur geprüft (2.2, 2.10); immer `shareable = false` |
| `audit_id` | string | Verweis auf den Audit-Eintrag (5.6); Pflicht bei `override_class = admin_wide`; von der Origin-Signatur abgedeckt |
| `single_source` | bool | `true` bei ausgehenden Nachrichten (Signal-Aggregat, Aggregat-Evidenz) unterhalb des vollen Diversitäts-Quorum; Empfänger gewichten sie minimal und zählen sie nicht auf `k_peer`/`k_c` (5.7, 5.8). Gleiches Feld im ausgehenden Aggregat; vom Master abgeleitet, nicht manuell setzbar, von der Origin-Signatur abgedeckt. Manuelle Blocks bis /24 bzw. /64 gehen nur mit `single_source = true` hinaus (5.3) |
| `target` | IP oder CIDR | |
| `action` | enum | `block`, `allow` (Override), `observe` (Canary-Verteilung, 5.8). Nicht zu verwechseln mit `receive_mode = observe` einer Verbindung (6.4): so empfangene Decisions werden lokal als nicht durchgesetzt markiert und nie verteilt. |
| `source` | enum | `local`, `peer`, `community`, `manual` |
| `score` | float | Score zum Entscheidungszeitpunkt |
| `confidence` | float | Anteil unabhängiger Bestätigungen |
| `scenarios` | list | beteiligte Szenarien |
| `created_at`, `expires_at` | timestamp | TTL |
| `strike` | u8 | Backoff-Stufe |
| `origin_master_id` | string | Ursprung |
| `provenance` | list | Liste `(master_id, hop_signature)` (hybride Hop-Signaturen), durch das Hop-Limit begrenzt (5.7) |
| `signature` | bytes | hybride Origin-Signatur des Ursprungs-Masters (Ed25519 + ML-DSA-65; 6.6) |

### 6.3 Zone

Ein Master verwaltet eine oder mehrere Zonen (Standard: eine); jede Zone hat eigene Policy, eigenes Quorum und eigene Allowlist.

| Feld | Typ | Beschreibung |
|---|---|---|
| `zone_id` | string | |
| `master_id` | string | |
| `policy` | struct | `T_local`, `k` (Stufen mit Hysterese über Zahl der `active`-Clients, 5.3), Fenster, Szenario-Gewichte, TTL-Grenzen |
| `trusted_proxies` | list CIDR | |
| `allowlist_ref` | ref | Zone-spezifische Allowlist |
| `dry_run` (Zone) | bool | Zonen-Schalter, signiert (Teil der Steuerinformation, Abschnitt 3); setzbar nur durch `admin` der Zone bzw. master-weit, Audit; gilt für alle Clients und Bouncer der Zone (Oder-Verknüpfung, 5.5) |
| `dry_run_until` (Zone) | timestamp, optional | optionaler Ablaufzeitpunkt des Zonen-Schalters (Prüfung gegen monotone Zeit bzw. signierte Master-Zeit, 2.2); leer = unbegrenzt |
| `dry_run` (Master-Konfiguration, kein Zonenfeld) | bool | `dry_run` am Master gilt für alle seine Zonen, Clients und Bouncer (Oder-Verknüpfung mit Zonen- und Client-/Bouncer-Schalter, 5.5); optionaler Ablaufzeitpunkt; optionale konfigurierbare Höchstdauer für Dry-Run ohne Verlängerung (Standard: aus) |
| `clients` | list | Clients mit `client_id`, hybridem Public Key (Ed25519 + ML-DSA-65), `trust`, `status` (`pending` / `active` / `suspended`), `dry_run` (bool, vom Master gesetzter Client-Dry-Run, signiert an `client_id` gebunden; wirksam per Oder-Verknüpfung mit lokalem, Zonen- und Master-Schalter, 5.5), `dry_run_until` (optionaler Ablaufzeitpunkt), `enrolled_at`, `last_seen`; entfernte Clients werden gelöscht, ihr Zertifikat/Schlüssel steht auf der Sperrliste. Jeder Client speichert zusätzlich den gepinnten hybriden Master-Schlüssel (Ed25519 + ML-DSA-65, wie `master_public_key` in 6.5; beim Enrollment hinterlegt) zur Prüfung der Blocklisten-Signatur; gepinnt über den Fingerprint im Enrollment-Token nach erfolgreicher Kanalbindung, Rotation nur per Key-Rollover (5.2) |

### 6.4 Peer

| Feld | Typ | Beschreibung |
|---|---|---|
| `peer_id` | string | |
| `operator_id` | string | vom Community-Betreiber bei der Aufnahme (nach Vouching) vergebene Betreiberidentität; Quorum zählt max. 1 Stimme pro operator_id |
| `endpoint` | URL | |
| `public_key` | bytes | hybrider Public Key (Ed25519 + ML-DSA-65; 32 B + 1.952 B); für nicht benachbarte Ursprungs-Master maßgeblich ist das Schlüsselverzeichnis (2.4, 5.2) |
| `tls_identity` | string | gepinntes Zertifikat (Peer-Pinning; zusammen mit dem gepinnten hybriden `public_key`) |
| `trust_level` | enum | `untrusted` / `observer` / `trusted` / `core` |
| `trust_score` | float | dynamisch |
| `role` | enum | `peer`, `upstream_community`, `downstream_submaster`, `access` (Access-Master, aus Sicht des kleinen Masters), `small_setup` (kleiner Master, aus Sicht des Access-Masters; Account-Bezug in 6.7) |
| `account_id` | string | nur bei `role = small_setup`: Verweis auf den Access-Account (6.7); stimmt mit der `account_id` im Zertifikat (SAN/URI) überein |
| `send_enabled` | bool | Senden an diese Verbindung ja/nein; ohne volles Quorum nur mit `single_source = true`, `shareable = false` nie (5.3/5.10) |
| `receive_mode` | enum | `apply` / `observe` / `none` (Empfangsmodus der Verbindung, 5.7) |
| `accept_policy` | struct | Szenarien, Max-TTL, Mindestscore; fremde Decisions breiter als /24 bzw. /64 werden immer abgelehnt (5.7) |
| `forward_policy` | struct | welche Decisions weitergegeben werden |
| `rate_limits` | struct | |

### 6.5 Bouncer

| Feld | Typ | Beschreibung |
|---|---|---|
| `bouncer_id` | string | aus dem Zertifikat abgeleitet |
| `zone_id` | string | Zone, deren Blockliste gelesen wird (Enrollment-Token an genau eine Zone gebunden) |
| `role` | enum | `bouncer` (nur lesend, keine Signale) |
| `status` | enum | `pending` / `active` / `suspended` (wie Clients) |
| `dry_run` | bool | vom Master gesetzter Dry-Run des registrierten Remote-Bouncers, signiert an `bouncer_id` gebunden (nicht für Bouncer-Agents/Pull-Konsumenten); wirksam per Oder-Verknüpfung mit lokalem, Zonen- und Master-Schalter (5.5) |
| `dry_run_until` | timestamp, optional | optionaler Ablaufzeitpunkt; leer = unbegrenzt |
| `public_key` | bytes | hybrider Public Key (Ed25519 + ML-DSA-65), beim Enrollment registriert; für die Kanalbindung (5.11) |
| `master_public_key` | bytes | gepinnter hybrider Master-Schlüssel (Ed25519 + ML-DSA-65) zur Prüfung der Blocklisten-Signatur (Abschnitt 3); beim Enrollment hinterlegt (gepinnt über den Fingerprint im Enrollment-Token nach erfolgreicher Kanalbindung, Rotation nur per Key-Rollover; 5.2); gilt für Bouncer-Agent und Proxy-Plugins |

### 6.6 Größen hybrider Schlüssel und Signaturen

| Objekt | Ed25519 | ML-DSA-65 | Hybrid (beide) |
|---|---|---|---|
| Public Key | 32 B | 1.952 B | 1.984 B |
| Signatur | 64 B | 3.309 B | 3.373 B |

Auswirkung: Jede Signatur und jeder Public Key ist deutlich größer als bei reinem Ed25519. Batching von Signalen (eine Signatur pro Batch statt pro Signal, Abschnitt 3) ist dadurch wichtiger. Jeder Hop der Herkunftskette (`provenance`) fügt eine hybride Signatur hinzu; das Hop-Limit (5.7) begrenzt daher auch die Größe der Herkunftskette.

### 6.7 Access-Account

Nur am Access-Master (Rolle `access`); ein Account = eine Betreiberidentität.

| Feld | Typ | Beschreibung |
|---|---|---|
| `account_id` | string | Betreiberidentität beim Access-Master; Bezugsgröße der Sybil-Bremse pro Account (5.4) |
| `login_identity` | struct | OIDC-Issuer und Subject (mit vom Provider als verifiziert gemeldeter E-Mail) oder verifizierte E-Mail-Adresse; E-Mail kanonisiert (Kleinschreibung, Entfernen von Plus-Suffixen, anbieterspezifische Punkt-Regeln konfigurierbar) vor Vergleich, Domain-Prüfung und Hashen |
| `master_public_keys` | list | registrierte hybride Public Keys (Ed25519 + ML-DSA-65) der kleinen Master dieses Accounts, beim Einlösen des Enrollment-Tokens hinterlegt (2.12), je Schlüssel mit Fingerprint und Registrierungszeitpunkt; durch den Account-Inhaber widerrufbar; neue Schlüssel gelten bis zum Ende einer konfigurierbaren Karenzzeit nur mit Minimalgewicht und erhalten danach den Account-Trust (2.12) |
| `trust` | float | niedriger Start-Trust; Zuwachs nur bei unabhängigen Bestätigungen, mit Deckel (5.4) |
| `status` | enum | `active` / `suspended` (Sperre, Verbindung abgelehnt; bei Entfernung Sperrliste, 2.3) / `removed` (nur als Sperreintrag mit Hash der kanonisierten `login_identity` (bei OIDC zusätzlich Issuer + Subject) ohne Klartext und ohne übrige Felder, nach Entfernung durch einen master-weiten `admin` wegen Missbrauch; Neuregistrierung nur mit Freigabe durch einen master-weiten `admin`; Aufbewahrungsdauer konfigurierbar, 5.10; bei Selbstlöschung kein Eintrag) |
| `created_at` | timestamp | Zeitpunkt der Registrierung |

---

## 7. Gegenüberstellung zu CrowdSec

| Aspekt | CrowdSec | swarmblock (Entwurf) |
|---|---|---|
| Sprache | Go | Rust |
| Grundidee | Logs lokal auswerten, Signale an zentrale Community-API, Blocklisten zurück | gleich |
| Topologie | Agent ↔ lokale API ↔ zentrale Community-API | Client → Master (Zone) ↔ Peer-Master, Community-Master → Sub-Master (Hierarchie) |
| Austausch zwischen Betreibern | über zentrale Community-API | Master-zu-Master (Peers) und föderierte Community-Master; kein zentraler Betreiber |
| Entscheidungshoheit | lokale Policy plus Community-Listen | explizit pro Master: Fremdsignale sind Eingaben mit Trust-Gewicht |
| Anti-Poisoning | Reputationsmechanismen auf Seiten der zentralen Plattform | im Protokoll verankert: Handshake-Pflicht, Diversitäts-Quorum, signierte Herkunft, Peer-Trust, Canary |
| Skalierung | zentral betrieben | Small (SQLite, ein Binary) bis Large (PostgreSQL + Bus, stateless Master) |
| Bouncer | separate Bouncer-Komponenten | Client-Enforcer (nftables, iptables/ipset, ufw) auf Linux plus separater Remote-Bouncer für Appliances, WAFs und Proxys |
| Verwaltung | CLI (`cscli`) und optionale Web-Konsole | CLI, REST-API und optionales, separat betriebenes Webpanel |

Die Tabelle beschreibt allgemeine Unterschiede im Konzept und ist keine Feature-Vollständigkeitsaussage zu CrowdSec.

---

## 8. Getroffene Entscheidungen

Stand: 2026-12-18.

| # | Thema | Entscheidung |
|---|---|---|
| 1 | Lizenz | Dual-Lizenz Apache-2.0 / MIT. |
| 2 | Bouncer/Durchsetzung | Client-Daemon nur Linux mit `Enforcer`-Trait: nftables, iptables/ipset (Legacy), ufw. Reverse-Proxy/WAF (nginx, Traefik, Envoy, Cloudflare, AWS WAF) und Firewalls/Appliances (OPNsense/pfSense, BSD pf, Windows-Firewall) bedient der separate Remote-Bouncer (`swarmblock-bouncer`, gleiche Codebasis) über deren jeweilige API bzw. per Pull (nginx, Traefik, Envoy, BSD pf, Windows-Firewall, siehe Nr. 24); er liest nur die Blockliste (eigene mTLS-Identität, Rolle `bouncer`). Auf FreeBSD und Windows läuft ausschließlich der Bouncer-Agent. |
| 3 | Community-Betrieb | Föderiert: mehrere gleichwertige Community-Master verschiedener Betreiber peeren einander; kein zentraler Betreiber. |
| 4 | Aufnahme neuer Sub-Master | Auf Community-Ebene: Vouching durch bestehenden Teilnehmer + Freigabe durch den Community-Betreiber, der die `operator_id` vergibt; Start mit niedrigem Trust. Kleine Setups nehmen alternativ über einen Access-Master teil (Nr. 32). |
| 5 | Datenschutz | An Peers/Community: IP + Szenario + Zeit + Aggregat-Evidenz; keine Client-IDs/Hostnamen; Absender nur als Master-/`operator_id`-Schlüssel; Rohlogs bleiben lokal; Aufbewahrungsfristen konfigurierbar (5.10). |
| 6 | Bus im Large-Setup | NATS JetStream (`async-nats`); Valkey-Streams als Bus entfallen. |
| 7 | KV-Store im Large-Setup | Valkey (geteilte Zähler/Rate-Limits). |
| 8 | Mindestanzahl Clients (`k`) | Skaliert mit der Zonengröße (Clients im Status `active`) über Stufen mit Hysterese; bei Änderung von `k` werden bestehende Decisions neu bewertet (5.3). `k = 1` bei kleinen Zonen zulässig, solche Decisions bleiben zonenintern (`shareable = false`); Nachrichten ohne volles Quorum gehen nur als `single_source` hinaus (Nr. 31). |
| 9 | Log-Quellen | Logdateien (inkl. Rotation), journald, Docker/Kubernetes-Container-Logs, Syslog-Empfang (nur TCP, empfohlen TLS mit Client-Zertifikat, Absender-Allowlist, Ingest-Rate-Limit pro Absender; ohne TLS reduziertes Vertrauen; kein UDP). |
| 10 | Zeit-Crate | `time`. |
| 11 | Admin-AuthN | Lokale Benutzer (Passwort + TOTP) für kleine Setups, OIDC optional; CLI mit API-Tokens; Browser-Sessions mit `HttpOnly`/`Secure`/`SameSite=Strict` + CSRF; OIDC mit Authorization Code + PKCE. |
| 12 | Allowlist-Quellen CDNs/Crawler | Automatisch publizierte Herstellerlisten (mit Integritätsprüfung) + Reverse-/Forward-DNS für Crawler. |
| 13 | Community → Sub-Master | Immer nur Vorschläge, keine Pflicht-Liste. |
| 14 | UI | Optionales separates Webpanel (React + TypeScript, Vite), zusätzlich CLI + REST + Grafana (2.11). |
| 15 | PKI | Eigene interne CA pro Master für dessen Clients und Bouncer (klassische Ed25519-Zertifikate, Nr. 27); Master-zu-Master per gepinntem Zertifikat und hybridem Schlüssel; keine gemeinsame Root-CA. |
| 16 | IPv6-Präfixlogik | Pro Szenario konfigurierbar; Zählung standardmäßig pro /64; das Szenario legt fest, ob Einzeladresse oder /64 gesperrt wird. |
| 17 | Szenario-Verteilung | Signierte Standard-Szenarien im Release; eigene Szenarien legt der Admin am Master ab, der sie signiert an seine Clients verteilt. Kein Hub. |
| 18 | CI-Plattform | Woodpecker für die Client-Pakete (seit 2026-12-21) und die Container-Images (seit 2026-12-22) (`.woodpecker/`); die übrigen Pipelines laufen noch auf GitHub Actions. Pakete und Images können später auf GitHub Actions wechseln. |
| 19 | Log-Tailing | `notify` + eigener Offset-Tracker. |
| 20 | journald-Anbindung | `journalctl -o json --follow` als Subprozess. |
| 21 | Lokaler Client-Zustand | `sqlx` (SQLite). |
| 22 | Admin-Autorisierung | Rollenmodell: `viewer`, `operator`, `admin`, je Rolle pro Zone oder master-weit vergeben; API-Tokens an Rolle und Geltungsbereich gebunden, mit Ablaufdatum (5.9). |
| 23 | Share-only/Empfangsmodus | Pro Peer-/Community-Verbindung getrennt: Senden (`send_enabled`) ja/nein; Empfangen (`receive_mode`) `apply`/`observe`/`none`. „Share-only" ist nur eine Voreinstellung (Senden = ja, Empfangen = `none`/`observe`). Gleiches Gewicht und alle Schutzmechanismen unverändert; Senden nach der Regel für ausgehende Nachrichten (5.3, Nr. 31) und nach 5.10 (5.7, 5.8, 6.4). |
| 24 | Ziele ohne Remote-API | Pull-Endpunkt + Hilfsdienst: Reverse-Proxys (nginx, Traefik, Envoy) holen die Blockliste vom Remote-Bouncer (Plugin oder Datei-/HTTP-Provider); BSD pf und Windows-Firewall bedient ein nur lesender Bouncer-Agent auf dem Zielhost. Kein SSH-Push. Der Bouncer-Agent ist das einzige Binary für FreeBSD/Windows (2.10). |
| 25 | Speicherort CA-/Signaturschlüssel | Abstrakter Schlüsselspeicher (Trait `KeyStore`). Standard: verschlüsselte Datei mit strikten Dateirechten (Small); optional Secret-Manager bzw. PKCS#11 (HSM/TPM) für Large/Community, PKCS#11 über `cryptoki` (2.3). |
| 26 | TLS-Schlüsselaustausch | `rustls` 0.23 mit Provider `aws-lc-rs`, nur TLS 1.3, einzige Gruppe X25519MLKEM768 (hybrid, kein klassischer Fallback) auf allen eigenen Pfaden; nur Cipher-Suites mit 256-Bit-Schlüsseln (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`) (5.11). |
| 27 | Kanal-Authentifizierung | Zertifikate bleiben klassisch (Ed25519, `rcgen`; kein Rust-Crate für hybride X.509-Zertifikate). Zusätzlich hybride Kanalbindung: Signatur des TLS-Exporter-Werts mit dem hybriden Schlüssel (Ed25519 + ML-DSA-65) direkt nach dem Handshake, beide Teilsignaturen müssen gültig sein; hybride Public Keys werden beim Enrollment registriert bzw. bei Peers gepinnt (5.11). |
| 28 | Signaturen und Parameter | Alle Signaturen auf Anwendungsebene hybrid (AND): Ed25519 + ML-DSA-65 (NIST-Kategorie 3; Public Key 1.952 B, Signatur 3.309 B); KEX X25519MLKEM768. Batching wichtiger, Hop-Limit begrenzt die Herkunftskette (6.6). |
| 29 | Krypto-Bibliothek | `aws-lc-rs` für alles (TLS-Provider, ML-KEM, ML-DSA, Ed25519); `ed25519-dalek` entfällt. ML-DSA-65 über das stabile Modul `aws_lc_rs::signature` (ab `aws-lc-rs` 1.20 geprüft); kein `unstable`-Feature nötig. Version pinnen und bei Updates prüfen. C/ASM-Abhängigkeit (2.8). |
| 30 | Fremdkomponenten | Eigene Pfade strikt, Infrastruktur Pflicht (PostgreSQL, Valkey: OpenSSL ≥ 3.5; NATS: Go ≥ 1.24; Reverse-Proxy des Webpanels), Durchsetzung durch Konfiguration plus Prüfung der ausgehandelten Gruppe beim Master-Start; Externe (Browser, Cloud-/Appliance-APIs, Listen-Downloads, OIDC) best effort (5.11). |
| 31 | Beiträge kleiner Setups | Signale/Aggregate unterhalb des vollen Quorums dürfen bei `send_enabled = true` nach außen, nur als `single_source = true`; Empfänger zählen sie nur mit Minimalgewicht (konfigurierbar), ein Peer-/Community-Quorum braucht mindestens `k_peer` bzw. `k_c` Beiträge ohne `single_source`. Decisions mit `shareable = false` verlassen die Zone nie. Beide Flags leitet nur der Master ab (nicht setzbar, von der Origin-Signatur abgedeckt) (5.3, 5.7, 5.8, 6.2). |
| 32 | Access-Master | Verbürgter Sub-Master (gleiches Binary) mit Rolle `access` nimmt Signale kleiner Setups auf; jeder verbürgte Community-Teilnehmer kann einen anbieten. Anmeldung per Self-Service (OIDC-Login oder verifizierte E-Mail, ein Account = eine Betreiberidentität `account_id`), sofort Enrollment-Token (einmalig, kurzlebig, an den Account gebunden, mit Fingerprints der Access-Master-CA, des hybriden Access-Master-Schlüssels und des hybriden Community-Master-Schlüssels, gepinnt), eingelöst per `swarmblockctl community join --token-file <pfad>` oder stdin (nie als Argument); Self-Service im Portal (Schlüssel einsehen/widerrufen, Tokens invalidieren, Account löschen), Meldung und Audit-Eintrag bei Token-Ausstellung/-Einlösung/Schlüsselregistrierung, Schlüsselzahl pro Account beim Join begrenzt; keine manuelle Freigabe, niedriger Start-Trust, neue Schlüssel mit Minimalgewicht bis zum Ende einer konfigurierbaren Karenzzeit. Der kleine Master erzeugt sein hybrides Schlüsselpaar lokal; Verbindung mit denselben Regeln wie Peer-Verbindungen (TLS 1.3, X25519MLKEM768, hybride Kanalbindung, hybride Signaturen); Registrierungs-/Join-Endpunkt rate-limitiert. Der Access-Master bildet ein eigenes Diversitäts-Quorum über Accounts (Mindest-`k`: mindestens zwei unabhängige Accounts, darunter nur `single_source = true`; ASNs/Subnetze erhöhen nur das Gewicht; nur selbst abgeleitete ASNs, gedeckelt) und meldet erst dann mit der `operator_id` seines Betreibers und Origin-Signatur an die Community, mit signierter Evidenz (Anzahl unabhängiger Accounts und ASNs/Subnetze); Sub-Master und Access-Master eines Betreibers zusammen eine Stimme pro `operator_id`; Evidenz ist Selbstauskunft, nur über Trust/Fehlalarmquote des Betreibers abgesichert. Bestehende Schutzregeln gelten sinngemäß; `send_enabled`/`receive_mode` wie bei allen Verbindungen (2.12, 5.4, 5.8, 6.7). |
| 33 | Dry-Run | Read-only-Modus per `dry_run: bool` pro Client/Bouncer, pro Zone und pro Master (Master-Schalter gilt für alle Zonen/Clients/Bouncer; wirksam ist die Oder-Verknüpfung aus Master-global, Zonen-Schalter, Master-Client-/Bouncer-Schalter und lokalem Schalter). Alles läuft normal (Auswertung, Signale, Decisions, Verteilung, alle Prüfungen), der Enforcer setzt jedoch keine neuen Sperren, auch keine lokalen Sofortsperren (Entfernungen laufen weiter, bestehende Sperren laufen per TTL aus); „würde sperren“/„würde abgelehnt“ wird als Log, Metrik und Webpanel-Statistik ausgewiesen. Wechsel am Master nur durch `admin` (als hybrid signierte, an `client_id` bzw. Bouncer-ID gebundene Steuerinformation; Zonen-Schalter durch `admin` der Zone bzw. master-weit), lokal nur durch root/privilegierten Enforcer; Log/Audit, Status samt Quelle in Webpanel/CLI/REST. Beim Verlassen übernimmt der Enforcer den gültig signierten Snapshot als Initial-Abgleich (Obergrenzen und Präfix-/Überlappungsprüfungen weiter wirksam, keine Ratenbegrenzung) ohne nachträgliche lokale Sofortsperren; Alarm bei aktivem Dry-Run periodisch (1.1, 2.2, 2.3, 2.7, 2.10, 2.11, 5.5, 6.3, 6.5). |
| 34 | Registrierung am Access-Master | OIDC (nur mit vom Provider verifizierter E-Mail) und verifizierte E-Mail bleiben erlaubt; E-Mail-Adressen werden kanonisiert; bekannte Wegwerf-E-Mail-Domains werden bei der Registrierung abgelehnt, auch bei OIDC (pflegbare, konfigurierbare Liste); offene Enrollment-Tokens pro Account konfigurierbar begrenzt. Erschwert billige Sybil-Accounts, ohne echte Nutzer auszuschließen (2.12). |
| 35 | Breite manueller Block-Overrides | `operator` sperrt manuell nur bis zur Präfixgrenze der automatischen Decisions (/24 bzw. /64); `admin` darf breitere Präfixe setzen (`override_class = admin_wide`), nur mit Audit-Eintrag und Pflicht-Begründung, Untergrenze, TTL-Pflicht und Obergrenze (Nr. 46). Never-Block und Allowlist gelten immer (Lücken-Ausschneiden des Enforcers, Nr. 47; 5.6, 2.2). |
| 36 | ASN im Community-Quorum | Verschiedene `operator_id` sind Pflicht; ASN-Vielfalt ist kein Pflichtkriterium, sondern erhöht nur das Gewicht, und zwar nur für ASNs, die der Empfänger selbst aus der Verbindungs-IP bzw. verifizierten Origin-Daten ableitet (Selbstauskunft des Access-Masters fließt nicht ein), pro Stimme gedeckelt. Legitime Betreiber beim selben Hoster können ein Quorum bilden (5.8). |
| 37 | Trust-Zuwachs von Clients | Es zählen nur Bestätigungen aus anderem Subnetz (/24 bzw. /48) oder anderem ASN als der bestätigte Client (konfigurierbar strenger: beides). Verstärkung nur bei anderem Betreiber (andere `operator_id`), gedeckelt pro bestätigender Quelle; andere Zone desselben Betreibers zählt wie innerhalb der Zone. Trust wächst in Ein-Betreiber-Zonen nur bei Clients in verschiedenen Subnetzen (5.4). |
| 38 | Join-Bestätigung | Keine verpflichtende Bestätigung neuer Schlüssel im Web-Account; Schutz über einmaligen, kurzlebigen Token, Benachrichtigung des Inhabers und Self-Service-Widerruf; neue Schlüssel starten mit Minimalgewicht und erhalten erst nach konfigurierbarer Karenzzeit den Account-Trust (2.12, 6.7). |
| 39 | Dry-Run bei Bouncern | Dry-Run gilt auch für Remote-Bouncer und Bouncer-Agent mit derselben Logik wie bei Clients: lokaler Schalter, signierter Schalter je Bouncer (an die Bouncer-ID gebunden), Zonen- und Master-Schalter, Oder-Verknüpfung. Master-Schalter je Bouncer nur für registrierte Remote-Bouncer; Bouncer-Agents nur lokal, Pull-Konsumenten ohne eigenen Schalter. Nichts Neues in Firewalls/WAFs, Meldung „würde sperren“; bei wirksamem Dry-Run liefert der Remote-Bouncer keine neuen Sperreinträge über den Pull-Endpunkt aus (Durchsetzung am Remote-Bouncer, 2.10, 6.5). |
| 40 | Weitergabe aus Dry-Run-Setups | Signale und Decisions aus Dry-Run-Setups werden normal an Peers/Community weitergegeben und zählen voll; Dry-Run betrifft nur die lokale Durchsetzung (2.3, 5.5). |
| 41 | Dry-Run-Schalter pro Zone | Zusätzlicher signierter Schalter pro Zone (nur `admin` der Zone bzw. master-weit, Audit); damit vier Oder-verknüpfte Quellen: lokal, pro Client/Bouncer, pro Zone, master-global (2.3, 5.9, 6.3). |
| 42 | Eintritt in den Dry-Run | Bereits gesetzte Sperren bleiben bestehen und laufen per TTL aus; Entfernungen wirken weiter (2.2, 5.5). |
| 43 | Befristung des Dry-Runs | Optional befristbar: Ablaufzeitpunkt beim Einschalten (Teil der signierten Steuerinformation bzw. lokal); ohne Frist unbegrenzt mit periodischem Alarm, optional konfigurierbare Höchstdauer (Standard: aus). Prüfung gegen monotone bzw. signierte Master-Zeit. Nach Ablauf wird wieder durchgesetzt (Initial-Abgleich; ohne gültigen Snapshot zuletzt gültig signierter Stand, Alarm; 2.2, 5.5). |
| 44 | Ablauf von `valid_until` im Dry-Run | Bei abgelaufener signierter Dry-Run-Information und nicht erreichbarem Master bleibt der Client/Bouncer im Dry-Run und löst einen Alarm aus, auch an master-weite `admin`/Betreiber; nur die bewusst gesetzte Befristung bzw. Höchstdauer beendet den Dry-Run, nicht das Auslaufen der Signaturgültigkeit (2.2, 2.7, 3). |
| 45 | Weitergabe manueller Blocks | Breite Admin-Blocks (breiter als /24 bzw. /64): immer `shareable = false`, verlassen den Master nie. Manuelle Blocks bis /24 bzw. /64: bei `send_enabled` nur mit `single_source = true`. Empfänger lehnen fremde Decisions breiter als /24 bzw. /64 grundsätzlich ab (5.3, 5.7, 6.4). |
| 46 | Grenzen für Admin-Blocks | Ausnahme nur mit hybrid signiertem `override_class = admin_wide` und `audit_id`, vom Enforcer/Bouncer-Agent selbst geprüft (kein IPC-Flag). Untergrenze Standard /16 (IPv4) bzw. /32 (IPv6), konfigurierbar nur enger; konfigurierbare Obergrenze für Anzahl breiter Blocks; TTL-Pflicht mit Deckel (2.2, 2.10, 5.6, 6.2). |
| 47 | Überlappung mit Never-Block/Allowlist | Lücke ausschneiden: Enforcer/Bouncer zerlegt das Präfix und sperrt alle Teilpräfixe außer den geschützten Adressen; Teilpräfixe zählen gegen die Obergrenzen. Der Master prüft manuelle Blocks beim Anlegen gegen globale/zonale Allowlist und Never-Block-Angaben und zeigt die ausgeschnittenen Bereiche an; Enforcer/Bouncer melden Zerlegungen/Ablehnungen an den Master (Metrik/Status). Never-Block für Remote-Bouncer: Master-Allowlist plus konfigurierte Betreiber-Adressen (2.2, 2.10, 5.6). |

Weitere Konzeptentscheidungen: lokale Sofortsperre des Clients (1.3, 2.2, 5.5), mehrere Zonen pro Master (1.1, 6.3), Client-Freigabe `pending` → `active` / `suspended` (5.2, 6.3), optionales Webpanel (2.11), Dry-Run (Nr. 33, 39–44).

Keine offenen Punkte.

---

## 9. Bewusste Nicht-Ziele dieses Dokuments

- Kein Zeitplan, keine Roadmap, keine Business-/Preisaspekte.
- Keine detaillierte Protokoll- oder Schema-Spezifikation (folgt vor Implementierung).
- Keine Festlegung der Parameterwerte (Schwellen, TTLs, Gewichte); die genannten Zahlen sind Beispiele.

---

## 10. Verifikation der Crate- und Paketnamen

Per crates.io-API am 2026-12-18 als existierend bestätigt (Auszug der Haupt-Crates, jeweils neueste stabile Version zum Prüfzeitpunkt):

`tokio` 1.54, `axum` 0.8, `tonic` 0.14, `tonic-health` 0.14, `rustls` 0.23 (0.23.49 mit Features `aws-lc-rs` und `prefer-post-quantum`), `prost` 0.14, `serde` 1.0, `sqlx` 0.9, `notify` 9.0, `aws-lc-rs` 1.20, `tracing` 0.1, `opentelemetry` 0.33, `metrics` 0.25, `metrics-exporter-prometheus` 0.19, `governor` 0.10, `moka` 0.12, `ipnet` 2.12, `iprange` 0.6, `rustables` 0.9, `nftables` 0.6, `async-nats` 0.53, `redis` 1.8, `rcgen` 0.14, `arc-swap` 1.9, `figment` 0.10, `clap` 4.6, `thiserror` 2.0, `anyhow` 1.0, `proptest` 1.12, `cargo-deny` 0.22, `tower` 0.5, `hickory-resolver` 0.26, `blake3` 1.8, `bollard` 0.22, `kube` 5.3, `totp-rs` 6.0, `argon2` 0.6, `syslog_loose` 0.24, `openidconnect` 4.1, `utoipa` 6.0, `time` 0.3, `cryptoki` 0.12.

Per npm-Registry (`curl -s https://registry.npmjs.org/<paket>`, ohne Installation) am 2026-12-18 als existierend bestätigt (jeweils `latest`): `react` 19.3, `typescript` 7.1, `vite` 8.4, `@tanstack/react-query` 5.108, `react-router` 8.5, `recharts` 3.11, `echarts` 6.1, `openapi-typescript` 7.13, `openapi-fetch` 0.17, `vitest` 5.1, `@playwright/test` 1.66, `eslint` 10.17.

Nicht per API geprüft, aus Bekanntheit genannt und vor Nutzung zu verifizieren: `tracing-opentelemetry`, `opentelemetry-otlp`, `tower-http`, `tokio-cron-scheduler`, `maxminddb`, `if-addrs`, `regex`, `serde_json`, `toml`, `rustls-pki-types`, `testcontainers`, `criterion`, `cargo-fuzz`, `cargo-nextest`, `cargo-audit`, `cargo-deb`, `cargo-generate-rpm`, `cargo-zigbuild`, `cross`, `async-trait`.
