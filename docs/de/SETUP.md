[English](../en/SETUP.md) | Deutsch

# swarmblock – Einrichtung Schritt für Schritt

Alle Befehle und Konfigurationsschlüssel sind aus dem Code und den Beispielkonfigurationen
übernommen (`crates/*/examples/*.toml`, clap-Definitionen in `src/main.rs` bzw.
`crates/swarmblock-cli/src/cli.rs`). Was nicht implementiert ist, steht in [STATUS.md](STATUS.md).
Die Funktionsweise erklärt [ARCHITECTURE.md](ARCHITECTURE.md).

**Wichtiger Hinweis vorab:** Der Client-Daemon startet nur mit einem **vom Master-Schlüssel signierten
Szenario-Paket** (`scenario_package`, siehe [Schritt 8.5](#85-szenario-paket)). Der Master erzeugt und
signiert es mit `swarmblock-master scenario sign`. Die Verteilung an die Clients erfolgt manuell: Der Master
schiebt keine Szenarien. Ohne dieses Paket läuft die Erkennung auf Clients nicht.

Inhalt:

1. [Voraussetzungen](#1-voraussetzungen)
2. [Bauen](#2-bauen)
3. [Master aufsetzen](#3-master-aufsetzen)
4. [Admin-Zugang](#4-admin-zugang-api-token-ctl-panel)
5. [Zone, Policy, Enrollment-Token](#5-zone-policy-enrollment-token)
6. [Webpanel](#6-webpanel)
7. [Dry-Run in der Einführungsphase](#7-dry-run-in-der-einführungsphase)
8. [Client einrichten](#8-client-einrichten)
9. [Remote-Bouncer](#9-remote-bouncer)
10. [Peering zweier Master](#10-peering-zweier-master)
    - [10a. Community-Master aufsetzen](#10a-community-master-aufsetzen)
11. [Betrieb](#11-betrieb)
12. [Troubleshooting](#12-troubleshooting)

## Überblick: Reihenfolge der Einrichtung

```text
 MASTER        3.1 Verzeichnisse und Konfiguration -> 3.3 Init (einmalig) -> 3.4 Start (systemd) oder 3.5 (Compose)
   |
 ADMIN         4.1 API-Token -> 4.2 swarmblockctl + CA-Export -> 4.3 Panel-Benutzer (optional)
   |
 ZONE          5 Zone, Policy, Enrollment-Token            (6 Webpanel, 7 Dry-Run: optional)
   |
 CLIENT        8.0 Paket installieren -> 8.1 Benutzer -> 8.2 client.toml -> 8.5 Szenario-Paket
   |           -> 8.3 Enrollment mit Token -> Freigabe (client approve [--expect-address <ip>])
   |           -> 8.4 enforcer.toml -> 8.6 Start und Statusprüfung
   |
 OPTIONAL      9 Remote-Bouncer -> 10 Peering zweier Master -> 10a Community-Master
               11 Betrieb (11a OIDC) -> 12 Troubleshooting
```

Checkliste (Abschnittsnummern wie im Inhalt oben):

- [ ] Voraussetzungen (1) und Bauen oder Installieren der Pakete (2)
- [ ] Master konfiguriert, initialisiert und gestartet (3)
- [ ] Admin-Token, `swarmblockctl` an die CA gepinnt (4)
- [ ] Zone, Policy und Enrollment-Token (5)
- [ ] Client-Paket installiert, Benutzer und `client.toml` gesetzt, Szenario-Paket vorhanden (8.0 bis 8.2, 8.5)
- [ ] Client enrolled (8.3), Client auf dem Master freigegeben (`--expect-address` optional)
- [ ] Enforcer konfiguriert, Dienste gestartet, Status geprüft (8.4, 8.6)
- [ ] Optional: Remote-Bouncer (9), Peering (10), Community-Master (10a); Betrieb (11)

---

## 1. Voraussetzungen

- Linux-Zielhosts für Master, Client und Bouncer (x86_64 oder aarch64). Der Client-Daemon läuft
  **nur auf Linux**.
- Systemd (für die mitgelieferten Units) oder Docker/Compose (nur Master und Bouncer als Image).
- Auf Clients: nftables (Standard), alternativ iptables+ipset oder ufw (experimentell).
- Zum Bauen: Docker (z. B. Colima). **Auf dem Host wird keine Software installiert**; gebaut und
  getestet wird in Containern.
- Erreichbarkeit: Clients/Bouncer müssen den Master auf `7443` (Datenpfad) und `7444`
  (Enrollment) erreichen; Master untereinander auf `7445` (nur Peering).

Ports des Masters (Beispielkonfiguration):

| Port | Zweck | Wer muss ihn erreichen |
|---|---|---|
| 7443/tcp | gRPC Datenpfad (Strict-mTLS) | Clients, Bouncer |
| 7444/tcp | Enrollment | Clients/Bouncer (nur beim Enrollment) |
| 8443/tcp | Admin-REST-API und Panel | nur Admin-Netz (Standard: Loopback) |
| 7445/tcp | Peer-Listener (nur wenn `peer_listen` gesetzt) | Peer-Master |
| 9464/tcp | Metriken/Health | Prometheus (Standard: Loopback) |

Firewall: 7443/7444 für die Client-Netze öffnen; 8443, 9464 nicht öffentlich freigeben.

---

## 2. Bauen

### 2.1 Entwicklungs-Image und Prüfungen (Makefile)

```sh
make dev-image    # einmalig
make check        # fmt + clippy
make test         # alle Tests
make images       # Docker-Images (siehe 2.3)
```

### 2.2 Release-Binaries

Die CI (`.github/workflows/release.yml`) baut bei einem Tag `vX.Y.Z` Archive für
`x86_64-unknown-linux-gnu` und `aarch64-unknown-linux-gnu` (glibc ≥ 2.28) mit den Binaries
`swarmblock-master`, `swarmblock-client`, `swarmblockctl`, `swarmblock-bouncer`. Images
baut sie nicht (siehe 2.3). Lokal ohne Host-Installation kann man im Dev-Image bauen (die Zielarchitektur ist die
des Containers; unter Colima/Apple Silicon also aarch64, und die glibc des Images ist neuer als 2.28):

```sh
mkdir -p dist
docker run --rm \
  -v swarmblock-cargo-registry:/usr/local/cargo/registry -v swarmblock-target:/work/target \
  -v "$PWD":/work -v "$PWD/dist":/dist -w /work swarmblock-dev \
  sh -c 'cargo build --release --locked -p swarmblock-master -p swarmblock-client -p swarmblock-cli -p swarmblock-bouncer \
         && cp target/release/swarmblock-master target/release/swarmblock-client \
               target/release/swarmblockctl target/release/swarmblock-bouncer /dist/'
```

(Der Befehl ist aus dem `RUN`-Muster des Makefiles abgeleitet; er steht nicht selbst im Makefile.)
Die Binaries kopiert man nach `/usr/bin/` der Zielhosts (die systemd-Units erwarten dort
`swarmblock-master`, `swarmblock-client`, `swarmblock-bouncer`).

### 2.3 Docker-Images

`make images` baut:

| Image | Inhalt |
|---|---|
| `swarmblock-master:latest` | Master (distroless, Benutzer 65532), ohne Panel |
| `swarmblock-master:panel` | Master mit Panel unter `/usr/share/swarmblock/panel` |
| `swarmblock-panel:latest` | statisches nginx-Panel (Port 8080) |
| `swarmblock-bouncer:latest` | Remote-Bouncer |

Die Images baut die Woodpecker-Pipeline:

- **Woodpecker** (`.woodpecker/docker-images.yml`, buildx) pusht `swarmblock-master`, `swarmblock-panel` und
  `swarmblock-bouncer` in die Forgejo-Container-Registry `git.ar21.de/sebleh/`, zum Beispiel
  `git.ar21.de/sebleh/swarmblock-master:dev`. Bei Pushes auf den Branch `dev` ist der Tag `dev` (Master mit
  Panel: `dev-panel`). Bei `v*`-Tags sind die Tags `<version>` und `latest` (Master mit Panel: `<version>-panel`
  und `panel`). Pushes auf andere Branches bauen nur; Pull Requests starten diese Pipeline nie.

Für den Client gibt es kein Image (er braucht Zugriff auf die Host-Firewall und läuft als systemd-Dienst).

---

## 3. Master aufsetzen

### 3.1 Verzeichnisse, Benutzer, Passphrase

Mit der mitgelieferten systemd-Unit (`packaging/systemd/swarmblock-master.service`) läuft der Master
als `DynamicUser`; Zustand liegt unter `/var/lib/swarmblock` (`StateDirectory`), Konfiguration unter
`/etc/swarmblock` (`ConfigurationDirectory`).

```sh
sudo install -d -m 0755 /etc/swarmblock
# Keystore-Passphrase: mindestens 16 Zeichen, Rechte 0600, nur root lesbar
sudo sh -c 'umask 077; head -c 32 /dev/urandom | base64 > /etc/swarmblock/passphrase'
```

Die Passphrase verschlüsselt den Keystore (CA-, Signatur- und TLS-Schlüssel). **Sichern Sie sie
getrennt vom Datenbackup**; ohne sie ist der Keystore unbrauchbar. Quellen (genau eine):
`[keystore] passphrase_file` (empfohlen; Datei 0600, Eigentümer root oder Master-Benutzer, kein
Symlink) oder die Umgebungsvariable `SWARMBLOCK_KEYSTORE_PASSPHRASE` (lesbar in `/proc/<pid>/environ`,
wird vererbt, daher weniger empfohlen).

### 3.2 Konfiguration

Vorlage: `crates/swarmblock-master/examples/master.toml` nach `/etc/swarmblock/master.toml`
kopieren. Mindestens anpassen:

```toml
master_id = "master-1"               # [a-z0-9-]{1,64}; bei Peering eindeutig
data_dir = "/var/lib/swarmblock"
grpc_listen = "0.0.0.0:7443"         # Datenpfad
enroll_listen = "0.0.0.0:7444"       # Enrollment
admin_listen = "127.0.0.1:8443"      # Admin-API (Default: Loopback)
enroll_public_endpoint = "master.example.com:7444"   # steht im Token; von Clients erreichbar
server_names = ["master.example.com", "192.0.2.10"]  # DNS/IP im Serverzertifikat

[keystore]
# Bei systemd-Credential: fester Pfad (die Konfiguration expandiert keine Variablen).
passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"
```

Wichtige weitere Schlüssel (alle aus `examples/master.toml`; per Umgebung überschreibbar mit Präfix
`SWARMBLOCK_` und `__` als Verschachtelung):

| Schlüssel | Bedeutung |
|---|---|
| `admin_allowed_networks` | Nicht-Loopback-`admin_listen` ist nur zulässig, wenn die Adresse hier liegt (sonst Startfehler) |
| `admin_allowed_origins` | erlaubte `Origin`-Werte schreibender Anfragen (nötig für das Panel) |
| `admin_trusted_proxies` | Reverse-Proxys (CIDR), deren `X-Forwarded-For` ausgewertet wird |
| `admin_allowed_sources` | erlaubte echte Client-IPs der Admin-API (sonst 403); Standard: Loopback + `admin_allowed_networks` |
| `admin_panel_dir` | Verzeichnis des Webpanels; der Master liefert es unter `/` aus |
| `metrics_listen`, `metrics_token_file` | Metriken/Health; Nicht-Loopback nur mit Token-Datei und Eintrag in `admin_allowed_networks` |
| `peer_listen`, `[peer]` | Peering (siehe [Abschnitt 10](#10-peering-zweier-master)) |
| `cert_validity_client` | Gültigkeit ausgestellter Client-/Bouncer-Zertifikate (Standard 7d, erlaubt 1h bis 90d) |
| `handshake_timeout`, `max_concurrent_handshakes` | Handshake-Limits |
| `[limits]` | Rate-Limits Enrollment und Admin-API |
| `[service]` | Zonen-Dienst: Batch-/Push-Limits, `blocklist_valid_for`, `snapshot_max_entries`, `manual_max_ttl`, `admin_wide_max_ttl`, Intervalle, Aufbewahrung, Stream-Limits |
| `[allowlist]` | globale/zonenweise Allowlists (`global`, `[allowlist.zones]`) |

**Eigene Adressen und Container.** Der Master sperrt nie die Adressen seiner eigenen Netzwerkschnittstellen und seiner Standard-Gateways; er liest sie beim Start und alle 10 Minuten (siehe [ARCHITECTURE 6.6](ARCHITECTURE.md)). Innerhalb eines Containers sind die Schnittstellen jedoch die des Containers, nicht die des Hosts. Der Master kennt die öffentliche Adresse des Hosts daher nicht. Tragen Sie diese öffentliche Adresse selbst unter `[allowlist] global` (oder unter `[allowlist.zones]` für eine Zone) ein; sonst wird eine Sperre auf sie nicht abgelehnt.

Nach dem Anlegen prüft jeder Befehl die Konfiguration; Syntaxfehler und unbekannte Werte führen zu
einem Startfehler.

### 3.3 Initialisieren (einmalig)

`init` legt Datenverzeichnis, Datenbank (`master.db`), CA, Signatur- und TLS-Schlüssel sowie die Zone
`default` an. Es muss als derselbe Benutzer laufen wie später der Master und Zugriff auf die
Passphrase haben:

```sh
# Variante systemd (gleiche Credential-/Benutzerumgebung wie der Dienst)
sudo systemd-run --pty --wait --collect \
  -p DynamicUser=yes -p StateDirectory=swarmblock -p StateDirectoryMode=0700 \
  -p ConfigurationDirectory=swarmblock -p UMask=0077 \
  -p LoadCredential=keystore_passphrase:/etc/swarmblock/passphrase \
  /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml

# Variante Docker-Compose (siehe 3.5)
docker compose run --rm master init --config /etc/swarmblock/master.toml
```

Ausgabe (auf stderr): Master-ID, Zone `default`, **CA-Fingerprint** und Master-Key-ID. Notieren Sie
sie für den späteren Abgleich. Bei einem abgebrochenen `init` bleibt `data_dir/.init-incomplete`
liegen; `init --force-cleanup` entfernt Datenbank und Keystore-Einträge und beginnt neu.

Die `systemd-run`-Eigenschaften oben müssen zur Unit passen (`DynamicUser` ordnet dem
`StateDirectory` eine feste UID-Zuordnung zu; die UID bleibt über Aufrufe mit demselben
Verzeichnis konsistent). Ist das Ihnen zu fragil, nutzen Sie stattdessen einen festen
Systembenutzer (`User=` statt `DynamicUser=` in einem Drop-in) und rufen `init` als dieser
Benutzer mit gesetzter `SWARMBLOCK_KEYSTORE_PASSPHRASE` bzw. `passphrase_file` auf. *(Diese
`init`-Aufrufvariante wurde nicht praktisch erprobt; die Unit selbst empfiehlt den Aufruf „als
derselbe Benutzer, z. B. systemd-run mit denselben Credentials“.)*

### 3.4 Starten (systemd)

```sh
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master
sudo systemctl status swarmblock-master
journalctl -u swarmblock-master -f
```

Die Unit setzt `LoadCredential=keystore_passphrase:/etc/swarmblock/passphrase`, keine Capabilities
(alle Ports > 1024) und ein gehärtetes Sandbox-Profil. Beim Start gleicht `run` ggf. ein älteres
Serverzertifikat (nur `serverAuth`) auf `serverAuth` + `clientAuth` an (Audit
`master.server_cert_reissued`).

### 3.5 Starten (Docker-Compose)

Anleitung und Kommentare stehen in `packaging/docker-compose.yml` und `packaging/README.md`:

1. Images bauen (`make images`) oder aus einer Registry beziehen (siehe 2.3) und `MASTER_IMAGE` setzen. Die
   Compose-Datei verwendet standardmäßig die lokalen Namen `swarmblock-master:latest` und `swarmblock-panel:latest`.
2. `./config/master.toml` anlegen (Vorlage: Beispiel) mit `data_dir = "/var/lib/swarmblock"` und im
   Abschnitt `[keystore]` `passphrase_file = "/run/secrets/keystore_passphrase"` (`passphrase_env`
   entfernen).
3. Passphrase als Docker-Secret ablegen (Eigentümer UID 65532):
   ```sh
   install -d -m 0700 -o 65532 secrets
   install -m 0600 -o 65532 /dev/null secrets/keystore_passphrase   # dann Passphrase eintragen (>= 16 Zeichen)
   ```
4. Einmalig initialisieren und starten:
   ```sh
   docker compose run --rm master init --config /etc/swarmblock/master.toml
   docker compose up -d
   ```

Das Compose-File veröffentlicht `7443`, `7444` und die Admin-API nur auf `127.0.0.1:8443`. Die
Compose-Datei liegt in `packaging/`; die relativen Pfade (`./config`, `./secrets`) beziehen sich auf
dieses Verzeichnis.

---

### 3.6 Bekannte Dienste (Listen von CDNs, Crawlern und Root-Servern)

Optional. Ohne `[[known_services]]` wird nichts geladen. Jeder Eintrag benennt eine Liste, die der Master über HTTPS
beim Anbieter abruft. Die Adressen darin werden nie blockiert (ADR-0016). Die Einträge stehen in `master.toml`;
`examples/master.toml` enthält ein auskommentiertes Beispiel.

```toml
[[known_services]]
name = "cloudflare"          # [a-z0-9-], höchstens 48 Zeichen, eindeutig
urls = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]   # 1 bis 4 https-URLs
scope = "global"             # "global": Allowlist aller Zonen; "community": Community-Allowlist
```

So funktioniert es:

- Die Listen werden beim Start und danach alle 24 Stunden im Hintergrund geladen. Nur `https` mit Prüfung des
  Zertifikats, ohne Weiterleitungen, ohne Proxy und nur für öffentliche Adressen. Je URL höchstens 1 MiB. Alle URLs
  eines Dienstes müssen gelingen. Sonst bleibt der zuletzt übernommene Stand in Kraft, der Fehler wird protokolliert
  und gezählt, und solange er anhält, wird höchstens ein Alarm pro Tag geschrieben (`alarm.known_service_failed`).
- Jedes Netz muss kanonisch, öffentlich und höchstens /8 (IPv4) beziehungsweise /19 (IPv6) breit sein. Ein
  fehlerhafter Eintrag verwirft den ganzen Abruf. Benachbarte und enthaltene Netze werden zusammengefasst.
- Der erste Abruf eines Dienstes wartet auf die Bestätigung (`alarm.known_service_pending`); vorher ist nichts in
  Kraft. Später ist eine Änderung groß, wenn mehr als 20 % der Einträge oder des abgedeckten Adressraums einer
  Adressfamilie gegenüber der zuletzt bestätigten Liste betroffen sind. Eine große Änderung wartet auf Bestätigung.
  Eine kleinere Änderung wird sofort übernommen und protokolliert (`known_service.adopt`). Da jede Änderung gegen die
  bestätigte Liste gemessen wird, summieren sich kleine Änderungen nicht unbemerkt: Die Gesamtabweichung bleibt bis
  zur nächsten Bestätigung innerhalb von 20 % (ADR-0016, geändert am 2026-12-22).
- Eine Übernahme verhält sich wie eine Änderung der Allowlist: Bestehende Blöcke auf den betroffenen Adressen werden
  angepasst, und die Clients erhalten eine neue Version der Allowlist.
- Die Einträge bleiben von Ihrer eigenen Allowlist getrennt. `swarmblockctl allowlist get` und
  `GET /api/v1/allowlist/global` zeigen nur die von Ihnen gepflegten Einträge.
- Die globale Liste einer Zone (Ihre Einträge plus die Einträge der bekannten Dienste) muss innerhalb von 2.000
  Einträgen bleiben, dem Limit der signierten Liste. Eine Übernahme, die es überschreiten würde, wird mit dem Alarm
  `alarm.known_service_refused` abgelehnt. Eine Änderung der Allowlist über die API, die es überschreiten würde, wird
  mit HTTP 422 abgelehnt, und es wird nichts gespeichert.
- Ein Dienst, der aus `master.toml` entfernt wird, verschwindet beim nächsten Start aus der Allowlist.
- Downgrade: Sobald eine Liste gespeichert ist, startet der Master mit Version 0.1.1 oder älter nicht, weil diese
  Versionen die gespeicherten `known:`-Zeilen der Allowlist ablehnen. Um die ältere Version trotzdem zu starten, den
  Master stoppen, die Datenbank sichern und die Zeilen der bekannten Dienste aus der SQLite-Datenbank entfernen:
  `DELETE FROM allowlists WHERE scope GLOB 'known:*';` und `DELETE FROM master_state WHERE key GLOB 'known_service:*';`.
  Die Listen sind danach nicht mehr in Kraft; ein späterer Start mit dieser Version lädt sie erneut und wartet auf
  Bestätigung.
- `scope = "community"` speist die Community-Allowlist der Community-Rolle (Abschnitt 10a).

Ausstehenden Stand bestätigen:

```sh
swarmblockctl known-service list                              # Stand, Unterschied der ausstehenden Liste, Prüfsumme
swarmblockctl known-service confirm cloudflare --hash <hash>  # braucht admin mit Geltungsbereich master
```

Im Panel: Seite *Allowlists*, Abschnitt *Bekannte Dienste*, Schaltfläche *Übernehmen*, dann *Ja, übernehmen*. Die
Bestätigung wird mit HTTP 409 abgelehnt, wenn sich der ausstehende Stand seit Ihrer Prüfung geändert hat. Dann
prüfen Sie die Liste erneut.

Geprüfte Quellen (GET-Anfragen am 22.12.2026; die Zahlen gelten nach dem Zusammenfassen, berechnet nach den obigen
Regeln; sie ändern sich mit den Anbietern):

| Name | Geltungsbereich | URL | Format | Einträge |
|---|---|---|---|---|
| `cloudflare` | global | `https://www.cloudflare.com/ips-v4`, `https://www.cloudflare.com/ips-v6` | Text, ein Netz je Zeile | 22 (15 IPv4, 7 IPv6) |
| `fastly` | global | `https://api.fastly.com/public-ip-list` | JSON | 24 (21 IPv4, 3 IPv6) |
| `google-crawlers` | global | `https://developers.google.com/static/crawling/ipranges/common-crawlers.json`, `https://developers.google.com/static/crawling/ipranges/special-crawlers.json` | JSON | 95 (vor dem Zusammenfassen 589) |
| `bing` | global | `https://www.bing.com/toolbox/bingbot.json` | JSON | 29 (IPv4) |
| `root-hints` | community | `https://www.internic.net/domain/named.root` (IANA-Root-Hints) | Text; die Adressen der Root-Server werden übernommen | 26 (13 IPv4, 13 IPv6) |

Hinweise: Die Google-Adresse `developers.google.com/search/apis/ipranges/...` leitet auf den Pfad `static` weiter. Der
Master folgt keinen Weiterleitungen, daher die `static`-URLs verwenden. Die vier globalen Quellen zusammen haben 170
Einträge. AWS und andere große Listen sind nicht aufgenommen (nicht gegen das Limit von 1 MiB geprüft).

Grenzen: Eine Rückwärts-/Vorwärts-DNS-Prüfung der Crawler gibt es nicht (siehe STATUS, Abschnitt 3). Die Schwelle
von 20 % ist fest. Die Listen sind nicht vom Anbieter signiert; ihre Unversehrtheit beruht auf HTTPS mit
Zertifikatsprüfung und auf den oben genannten Prüfungen. Die Metrik `swarmblock_known_service_fetches_total{service,
result}` zählt die Abrufe je Dienst.

## 4. Admin-Zugang (API-Token, ctl, Panel)

### 4.1 API-Token erzeugen (lokal auf dem Master-Host)

```sh
swarmblock-master api-token create --config /etc/swarmblock/master.toml \
  --name admin --role admin --scope master --ttl 30d
```

- `--name`: `[a-z0-9][a-z0-9._-]{0,63}` (erscheint im Audit-Log).
- `--role`: `viewer`, `operator` oder `admin`.
- `--scope`: `master` oder `zone:<id>`.
- `--ttl`: höchstens `365d`.

Das Token (`swbt1.…`) wird **nur einmal** auf stdout ausgegeben. Speichern Sie es in einer Datei mit
Rechten 0600 (die CLI lehnt gruppen-/weltlesbare Token-Dateien ab).

```sh
install -d -m 0700 ~/.config/swarmblock
( umask 077; swarmblock-master api-token create ... > ~/.config/swarmblock/token )
```

### 4.2 CA exportieren und `swarmblockctl` konfigurieren

`swarmblockctl` pinnt die Master-CA (TLS 1.3, nur X25519MLKEM768). Export auf dem Master-Host:

```sh
swarmblock-master ca-export --config /etc/swarmblock/master.toml > master-ca.pem
```

Kopieren Sie die Datei auf den Admin-Rechner und prüfen Sie den Fingerprint gegen die Ausgabe von
`init`. Konfigurationsdatei `~/.config/swarmblock/ctl.toml` (Standardpfad; Schlüssel: `url`, `ca`,
`token_file`):

```toml
url = "https://master.example.com:8443"
ca = "~/.config/swarmblock/master-ca.pem"
token_file = "~/.config/swarmblock/token"
```

Die URL muss einen im Serverzertifikat enthaltenen Namen verwenden (`server_names`) und für den
Admin-Rechner erreichbar sein; `admin_listen`/`admin_allowed_networks` müssen das zulassen. Alternativ
per Optionen: `--url`, `--ca`, `--token-file`, `--token-stdin`, `--config`; oder Umgebungsvariable
`SWARMBLOCK_TOKEN`. Ausgabe als JSON mit `--json`.

Test:

```sh
swarmblockctl zone list
```

### 4.3 Panel-Benutzer mit Passwort und TOTP

```sh
swarmblock-master user create --config /etc/swarmblock/master.toml \
  --name alice --role admin --scope master
```

Das Passwort (mindestens 12 Zeichen) wird am Terminal ohne Echo zweimal abgefragt, sonst als eine
Zeile von stdin gelesen. Das TOTP-Geheimnis erscheint **einmalig** als `otpauth://`-URI und Base32
auf stdout; in eine Authenticator-App übernehmen. Weitere Befehle: `user reset-totp --name …`
(beendet alle Sessions), `user disable --name … [--force]` (der letzte aktive `admin@master` wird nur
mit `--force` gesperrt).

Über die Admin-API/CLI (als `admin@master`): `swarmblockctl user create --name … --role … --scope …
--password-file <Datei|->`, sowie `user list | delete | disable | enable`.

---

## 5. Zone, Policy, Enrollment-Token

`init` hat bereits die Zone `default` angelegt. Weitere Zonen:

```sh
swarmblockctl zone list
swarmblockctl zone create kunde-a                      # Standard-Policy
swarmblockctl zone create kunde-b --policy policy.json # eigene Policy (JSON)
swarmblockctl zone policy get kunde-a > policy.json
swarmblockctl zone policy set kunde-a policy.json
```

Die Policy ist ein JSON-Objekt (unbekannte Felder werden abgelehnt), u. a. `t_local`, `k_tiers`,
`k_hysteresis`, `window_secs`, `per_client_cap`, `scenarios` (Gewicht, `half_life_secs`,
`block_scope`), `ttl_base_secs`, `ttl_max_secs`, `backoff_factor`, `trust`, `peer` (Quorum auf
Peer-Ebene). Ausgangspunkt ist die Ausgabe von `zone policy get`. Die Standard-Policy enthält die
Szenarien `ssh-bruteforce` und `http-exploit`; die Szenarionamen in Signalen müssen in der Policy
der Zone vorkommen.

### Einzel-Client-Modus (`allow_single_client`)

Standardmäßig muss ein Schlüssel über die Score-Schwelle `t_local` und die Stufe `k` der Zone kommen;
mit den Standardwerten reicht dafür ein einzelner Client nicht. Für Zonen mit genau einem Host kann
der Schalter `allow_single_client` gesetzt werden: Dann darf ein einzelner Client allein eine
Block-Decision auslösen. Der Schalter ist je Zone gesetzt und steht standardmäßig
auf `false`; bestehende Policies ohne das Feld bleiben unverändert.

Erforderliche Werte: `max_trust * per_client_cap` muss mindestens `t_local` ergeben. Sonst lehnt der
Master die Policy ab, weil der Schalter dann wirkungslos wäre. Die Fehlermeldung nennt, welcher
Wert erhöht (`per_client_cap`, `max_trust`) oder gesenkt (`t_local`) werden muss. Die sonst übliche
Kopplung `peer.aggregate_max_score + max_trust * per_client_cap < t_local` entfällt in diesem Modus.
In diesem Modus zählen Signale von anderen Mastern nie zum Score der Zone, auch nicht bei mehreren
lokalen Clients. Ein Fremdsignal ersetzt so nie lokale Evidenz.

Beispiel (Standardwerte für `t_local` 3.0 und `max_trust` 0.9, `per_client_cap` auf 4.0 erhöht,
also 0.9 × 4.0 = 3.6 ≥ 3.0):

```json
{
  "allow_single_client": true,
  "t_local": 3.0,
  "max_trust": 0.9,
  "per_client_cap": 4.0
}
```

Die k-Stufen gelten unverändert. Bei weniger als 5 aktiven Clients ist `k = 1`, dann lösen einzelne
Clients allein aus. Wächst die Zone in eine Stufe mit `k >= 2` (ab 5 aktiven Clients in der
Standard-Policy), lösen einzelne Clients nichts mehr aus; der Schalter wirkt dann nicht mehr von
selbst. Solche Einzel-Decisions sind nicht `shareable` und verlassen die Zone nie.

Der Schalter senkt den Schutz: Ein kompromittierter oder fehlkonfigurierter Client kann allein
Sperren auslösen. Nur für Setups mit einem einzigen Host verwenden.

**Hinweis für Testaufbauten:** Mit den Standardwerten sperrt eine frische Zone praktisch nie. Neue
Clients starten mit Trust 0.1 und tragen damit höchstens 0.2 bei, die Schwelle liegt bei 3.0. Für
einen Test setzt man `trust.initial_trust` (z. B. 0.9, muss ≤ `max_trust` sein) in der Zone-Policy,
**bevor** die Clients enrolliert und freigegeben werden. Der Master setzt den Start-Trust beim
Freigeben (`approve`) eines neuen Clients auf den Wert der Zone, sofern dessen Trust noch 0 ist;
Bouncer sind davon nicht betroffen. Ein späteres Ändern wirkt nicht auf bereits freigegebene Clients.
Mit diesen Werten sollen zwei Clients, die dieselbe IP melden, rechnerisch 2 × (0.9 × 2.0) = 3.6 ≥ 3.0
erreichen (Deckel `per_client_cap` = 2.0 als Standard); der tatsächliche Beitrag hängt von den
Signalen ab.

**Start-Trust pro Client:** Ein Administrator kann einem einzelnen Client beim Freigeben einen höheren
Start-Trust geben statt des `initial_trust` der Zone (das Feld `trust` im Freigabe-Request oder
`client approve --trust`, siehe Abschnitt zur Client-Freigabe). Der Wert muss größer als 0 und höchstens
`max_trust` sein; er ersetzt den aktuellen Trust des Clients. Sinnvoll ist das für einen Host, den Sie
betreiben und voll vertrauen und der von Anfang an stärker zählen soll, zum Beispiel ein eigener Server in
einer Zone mit einem Host. Ein solcher Client trägt von Beginn an mehr Gewicht; ein kompromittierter Client
richtet deshalb mehr Schaden an, bis er erkannt und gesperrt wird. Sonst bei der Zonen-Vorgabe bleiben.

Allowlists:

```sh
printf '203.0.113.0/24\n' > allow.txt
swarmblockctl allowlist set allow.txt                  # global
swarmblockctl allowlist set --zone kunde-a allow.txt   # je Zone
swarmblockctl allowlist get --zone kunde-a
```

Der Master sperrt nie: die Admin- und Management-Netze (`admin_allowed_networks`, `admin_allowed_sources`; ein Wildcard `/0` zählt nicht), die Adressen der konfigurierten Peers und Community-Master sowie die Adressen aktiver eigener Clients der Zone. Automatische und eingehende Entscheidungen, die solche Adressen treffen, werden verworfen. Manuelle Blocks werden an diesen Bereichen ausgeschnitten; die Antwort nennt die ausgeschnittenen Bereiche (`cut_out`), und ist nichts übrig, wird die Anfrage mit 422 abgelehnt. Hostnamen der Peers werden beim Start, bei Änderungen und alle 10 Minuten neu aufgelöst; schlägt eine Auflösung fehl, gelten die letzten bekannten Adressen weiter. Passt eine Client-Adresse nicht mehr in die Adresstabelle (100.000 Einträge), ist dieser Client nicht geschützt; der Master meldet das als Alarm, höchstens einmal je Minute.

Nach einer Änderung der Allowlist passt der Master die bestehenden aktiven Blocks im geänderten Geltungsbereich an: Vollständig erfasste Decisions werden zurückgezogen, teilweise überlappende durch die verbleibenden Teilnetze ersetzt (bei mehr Teilen als `max_block_parts` ebenfalls zurückgezogen). Decisions aus Peer- oder Community-Quellen werden immer ganz zurückgezogen. Die Antwort von `PUT /allowlist` nennt die Zahl der zurückgezogenen (`decisions_revoked`) und ersetzten (`decisions_cut`) Decisions sowie `decisions_failed`: Decisions, die unverändert blieben, weil Widerruf oder Ersatz nicht gespeichert werden konnte.

Enrollment-Token (einmalig verwendbar, an Zone und Art gebunden):

```sh
swarmblockctl token create --zone default --kind client --ttl 15m > client.token
# oder direkt auf dem Master-Host:
swarmblock-master token create --config /etc/swarmblock/master.toml --zone default --kind client --ttl 15m
```

`--kind` ist `client` oder `bouncer`. Das Token übertragen Sie **out-of-band** auf den Zielhost
(es enthält die Pins von CA und Master-Schlüssel). Auf stdout steht ausschließlich das Token.

---

## 6. Webpanel

Das Panel ist eine statische SPA (`web/`), die ausschließlich `/api/v1` derselben Origin anspricht
(Details und Reverse-Proxy-Beispiele: [web/README.md](../../web/README.md)). Voraussetzung ist ein
Panel-Benutzer (4.3). Das Session-Cookie `__Host-swb_session` erfordert HTTPS.

### Variante A (empfohlen): Master liefert das Panel selbst aus

1. Panel bauen und bereitstellen: `make web` (erzeugt `web/dist`), oder Image `swarmblock-master:panel`
   (enthält das Panel unter `/usr/share/swarmblock/panel`).
2. In `master.toml`:
   ```toml
   admin_panel_dir = "/usr/share/swarmblock/panel"      # bzw. Pfad zu web/dist
   admin_listen = "0.0.0.0:8443"                        # oder Admin-Adresse
   admin_allowed_networks = ["10.0.0.0/24"]             # nötig bei Nicht-Loopback
   admin_allowed_origins = ["https://master.example.com:8443"]  # Origin = Admin-API selbst
   ```
   Ohne passenden Eintrag in `admin_allowed_origins` lehnt der Master Login und schreibende
   Anfragen mit 403 ab.
3. Aufruf: `https://master.example.com:8443/`. Der Browser muss die Master-CA (`ca-export`)
   vertrauen (im Browser/Betriebssystem importieren), weil das Serverzertifikat von der internen CA
   stammt.
4. Compose: `MASTER_IMAGE=swarmblock-master:panel docker compose up -d` (Im Container ist die Quelle
   nicht Loopback: `admin_allowed_networks` auf das Docker-Netz setzen.)

### Variante B: nginx/Caddy als Reverse-Proxy

Panel und API müssen dieselbe Origin haben (keine CORS-Freigaben). Der Proxy liefert `dist/` aus
und leitet `/api/v1` an den Master (TLS, Zertifikat gegen die Master-CA prüfen). Vollständige
Caddy-/nginx-Beispiele inkl. Sicherheits-Headern: `web/README.md`. In `master.toml`:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]                 # IP des Proxys (für die echte Client-IP)
admin_allowed_origins = ["https://panel.example.org"]   # exakt die Origin des Panels
```

Für das mitgelieferte nginx-Image: `docker compose --profile nginx-panel up -d` (Port 8080 nur
Loopback; davor einen TLS-Reverse-Proxy setzen). `X-Forwarded-For` wird nur ausgewertet, wenn der
direkte Peer in `admin_trusted_proxies` steht.

---

## 7. Dry-Run in der Einführungsphase

Empfehlung: Neue Zonen/Clients zunächst im Dry-Run betreiben, die Signale/Decisions auf Plausibilität
prüfen und erst dann scharf schalten. Wirksam ist die **Oder-Verknüpfung** der Ebenen (Funktionsweise:
[ARCHITEKTUR 6.5](ARCHITECTURE.md#65-dry-run)); solange ein Client noch keinen Control-Frame vom Master
akzeptiert hat, ist er fail-safe im Dry-Run.

| Ebene | Befehl | Wer darf |
|---|---|---|
| Master (alle Zonen) | `swarmblockctl master dry-run on --until 24h` | `admin@master` |
| Zone | `swarmblockctl zone dry-run <zone> on --until 24h` | `admin` (Zone bzw. master) |
| Client/Bouncer | `swarmblockctl client dry-run --zone <zone> <client-id> on --until 2h` | `admin` |
| Lokal (Client) | `dry_run = true` in `enforcer.toml` (nur root) | root |
| Lokal (Bouncer) | `dry_run = true` in `bouncer.toml` | root/Betreiber |

`on|off`; `--until <Dauer>` setzt einen Ablauf ab jetzt (`s`, `m`, `h`, `d`). Der Enforcer kann die
Dauer zusätzlich mit `dry_run_max_secs` deckeln. Jeder Wechsel steht im Audit-Log.
Status sichtbar im Panel („Master-Dry-Run“), in der API und in der Metrik
`swarmblock_dry_run_active`.

Im Dry-Run werden keine neuen Sperren gesetzt (auch keine lokalen Sofortsperren); bestehende laufen
per TTL aus, Entfernungen laufen weiter. Beim Ausschalten setzt der Enforcer die Sollmenge als
Initial-Abgleich.

---

## 8. Client einrichten

Auf jedem zu schützenden Linux-Host. Reihenfolge: Benutzer → Konfiguration → Szenario-Paket →
`enroll` → Freigabe → Enforcer-Konfiguration → Dienste starten.

### 8.0 Installation als Paket (empfohlen)

Das Paket `swarmblock-client` (`.deb` und `.rpm`, x86_64 und aarch64) enthält das Programm
`/usr/bin/swarmblock-client`, die drei Units, die sysusers.d- und tmpfiles.d-Dateien sowie
Beispielkonfigurationen unter `/usr/share/doc/swarmblock-client/examples/`. Es legt **keine**
Konfiguration an und startet **keine** Dienste.

Die Pakete liegen in der Paket-Registry des Forgejo-Servers. Platzhalter ersetzen: `<forgejo-host>`
(Server) und `<owner>` (Besitzer des Repositorys).

Debian/Ubuntu (apt):

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://<forgejo-host>/api/packages/<owner>/debian/repository.key \
     -o /etc/apt/keyrings/forgejo-<owner>.asc
echo "deb [signed-by=/etc/apt/keyrings/forgejo-<owner>.asc] https://<forgejo-host>/api/packages/<owner>/debian stable main" \
     | sudo tee /etc/apt/sources.list.d/forgejo-<owner>.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

RHEL/Rocky/Fedora (dnf) — auf einem echten Forgejo-17-Server geprüft:

```sh
sudo tee /etc/yum.repos.d/swarmblock.repo >/dev/null <<'EOF'
[swarmblock]
name=swarmblock
baseurl=https://<forgejo-host>/api/packages/<owner>/rpm
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=https://<forgejo-host>/api/packages/<owner>/rpm/repository.key
EOF
sudo dnf install swarmblock-client
```

- Forgejo liefert unter `https://<forgejo-host>/api/packages/<owner>/rpm.repo` eine Repo-Datei mit
  `baseurl=…/rpm`, `gpgcheck=1` und `gpgkey=…/rpm/repository.key`; die Schlüssel-URL existiert. Die
  Pakete dieses Projekts sind **nicht signiert** (`build.sh` ruft kein `rpmsign` auf). Mit `gpgcheck=1`
  aus der erzeugten Datei würde dnf sie deshalb ablehnen. Die Datei oben übernimmt `baseurl` und
  `gpgkey` und setzt `gpgcheck=0`.
- Forgejo signiert die Repo-Metadaten. Diese enthalten die Prüfsumme jedes Pakets, deshalb werden die
  Pakete trotzdem geprüft; dasselbe Prinzip wie bei apt. `gpgcheck=0` und `repo_gpgcheck=1` dürfen nie
  gleichzeitig ausgeschaltet sein.
- Die Signaturprüfung der Repo-Metadaten ist noch nicht mit einem veröffentlichten Paket getestet.
  Paketsignierung (`rpmsign`) ist im Projekt noch nicht eingerichtet.

Bei einem privaten Repository braucht apt bzw. dnf Zugangsdaten. Bei apt gehören sie in die Quelldatei, bei dnf in die
Repo-Datei, die Sie selbst anlegen. Tippen Sie sie nie in einen Befehl ein, damit sie nicht in der Shell-Historie landen.
Die Datei in `/etc/yum.repos.d/` ist standardmäßig für alle Benutzer lesbar; enthält sie ein Token, schränken Sie sie mit
`chmod 600` ein. Das Format der Zugangsdaten in der URL ist in dieser Anleitung nicht geprüft; es steht in der
Forgejo-Dokumentation (RPM-Registry). Für apt ist das Format
der Zugangsdaten nicht geprüft; `repository.key` und die Quellzeile oben stammen aus der
Forgejo-Dokumentation (Debian-Registry).

Update: `sudo apt-get upgrade swarmblock-client` bzw. `sudo dnf upgrade swarmblock-client`. Laufende
Dienste werden dabei neu gestartet, gestoppte bleiben gestoppt.

Entfernen: `sudo apt-get remove swarmblock-client` bzw. `sudo dnf remove swarmblock-client`. Dabei
werden die Dienste gestoppt und deaktiviert. `/etc/swarmblock` (Konfiguration und Schlüssel) und die
Zustandsverzeichnisse `/var/lib/swarmblock*` bleiben erhalten, ebenso die Benutzer.

Nach der Installation folgen die Schritte aus 8.2 bis 8.6: Konfiguration (Vorlagen in
`/usr/share/doc/swarmblock-client/examples/`), Enrollment (8.3), Enforcer-Konfiguration (8.4),
Szenario-Paket (8.5), dann `sudo systemctl enable --now swarmblock-enforcer swarmblockd` (8.6).

Abschnitt 8.1 beschreibt die manuelle Installation für alle, die das Paket nicht verwenden. Wer das Paket nutzt, überspringt 8.1 und macht mit den oben genannten Schritten weiter, beginnend mit der Konfiguration (8.2) und dem Enrollment (8.3).

### 8.1 Installation und Benutzer (manuell)

```sh
sudo install -m 0755 swarmblock-client /usr/bin/swarmblock-client
sudo groupadd --system swarmblock
sudo useradd --system --gid swarmblock --no-create-home --shell /usr/sbin/nologin swarmblock
sudo useradd --system --gid swarmblock --no-create-home --shell /usr/sbin/nologin swarmblock-enforcer
sudo install -d -m 0755 -o root -g root /etc/swarmblock
sudo install -m 0644 crates/swarmblock-client/packaging/systemd/swarmblockd.service \
                     crates/swarmblock-client/packaging/systemd/swarmblock-enforcer.service /etc/systemd/system/
```

(Die Units erwarten die Benutzer `swarmblock` (Daemon) und `swarmblock-enforcer`, Gruppe
`swarmblock`; `swarmblock-enforcer` ist per Alternative auch durch `User=root` ersetzbar.
Die Dateien `packaging/sysusers.d/swarmblock.conf` und `packaging/tmpfiles.d/swarmblock.conf` gehören
bei manueller Installation nach `/usr/lib/sysusers.d/` bzw. `/usr/lib/tmpfiles.d/` (siehe
`packaging/README.md`); das Paket aus 8.0 installiert sie automatisch.) Für den Docker-Reader (nur wenn Docker-Container-Logs gelesen werden) bekommt die Unit `swarmblock-docker-reader.service` die Gruppe `docker` zur Laufzeit (`SupplementaryGroups=docker`), nur solange der Reader läuft; eine dauerhafte Mitgliedschaft wird nicht angelegt (kein `usermod -aG docker`). Docker muss daher vor dem Start des Readers installiert sein (damit die Gruppe `docker` existiert); sonst kann systemd die Zusatzgruppe nicht auflösen und der Reader startet nicht (Status 216/GROUP). Der Daemon-Benutzer braucht Leserechte auf die
Logs; die Unit setzt `SupplementaryGroups=systemd-journal adm`.

### 8.2 `client.toml`

Vorlage: `crates/swarmblock-client/examples/client.toml` → `/etc/swarmblock/client.toml`:

```toml
state_dir = "/var/lib/swarmblock"
master_key_file = "/etc/swarmblock/master.pub"        # vom Enrollment geschrieben (root-eigen)
scenario_package = "/etc/swarmblock/scenarios.pkg"    # signiertes Szenario-Paket (8.5)
enforcer_socket = "/run/swarmblock/enforcer.sock"
allowlist = ["192.0.2.0/24"]                          # lokal: nie Signale/Sperren
trusted_proxies = []                                  # für X-Forwarded-For
batch_interval_secs = 2                               # 1..5
batch_max = 100                                       # 1..500

[master]
url = "http://master.example.com:7443"   # Schema immer http:// (TLS übernimmt der Connector)
addr = "master.example.com:7443"         # Host = TLS-Servername (muss in server_names stehen)
reconnect_min_secs = 1
reconnect_max_secs = 60
heartbeat_interval_secs = 30
renew_remaining_fraction = 0.3333        # Zertifikat erneuern, wenn weniger als dieser Bruchteil der Laufzeit übrig ist

[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]   # absolute Pfade
journald_units = ["sshd"]
journalctl_path = "/usr/bin/journalctl"                      # absolut

# optional, nur TCP
# [sources.syslog]
# listen = "0.0.0.0:6514"
# allowed_senders = ["198.51.100.10"]      # darf nicht leer sein; ohne TLS-Dateien läuft der Empfänger im Klartext (reduziertes Vertrauen)
# tls_cert_file = "/etc/swarmblock/syslog.crt"   # TLS nur 1.3; Zertifikat und Schlüssel gemeinsam
# tls_key_file = "/etc/swarmblock/syslog.key"
# tls_client_ca_file = "/etc/swarmblock/syslog-senders-ca.pem"  # optional: mTLS, Absender mit Client-Zertifikat erhalten Vertrauen SyslogTls
# tls_pq_only = false                      # true: nur X25519MLKEM768 als Schlüsselaustausch (Standard: X25519MLKEM768 und X25519)

[immediate]            # lokale Sofortsperren (nur Szenarien mit unambiguous = true)
ttl_secs = 3600
limit = 3
period_secs = 3600
```

Der lokale Dry-Run-Schalter gehört zur Enforcer-Konfiguration, nicht hierher.

Syslog-TLS: `tls_pq_only = true` erlaubt am Empfänger nur den Schlüsselaustausch X25519MLKEM768
(post-quantum); Absender ohne diesen Schlüsselaustausch können sich dann nicht verbinden. rsyslog
für TLS mit X25519MLKEM768 braucht OpenSSL >= 3.5.

Verzeichnisrechte: `/etc/swarmblock` muss root-eigen und nicht gruppen-/weltbeschreibbar sein.
Das Zustandsverzeichnis (`state_dir`) enthält `state.db` und `keys/` (Dateien 0600, Verzeichnis 0700)
und muss dem Daemon-Benutzer gehören. `enroll` läuft als root; der Code führt kein `chown` aus.
Mit der Unit legt systemd (`StateDirectory=swarmblock`) das Verzeichnis für den Benutzer
`swarmblock` an; falls Dateien nach `enroll` root gehören, einmalig
`sudo chown -R swarmblock:swarmblock /var/lib/swarmblock` ausführen (`master.pub` bleibt root-eigen).
*(Der Ablauf Enroll-als-root → Dienst-als-swarmblock wurde hier nicht praktisch erprobt.)*

### 8.3 Enrollment

Auf dem Host als **root** (damit `master.pub` root-eigen ist, was der Enforcer verlangt):

```sh
sudo swarmblock-client enroll --config /etc/swarmblock/client.toml --token-file client.token
# oder Token von stdin:  ... --token-file -
```

Das Token wird nie als Argument akzeptiert. Ausgabe: `enrolled as client <client-id> in zone <zone>;
waiting for approval by an administrator`. **Notieren Sie die Client-ID** (für `enforcer.toml`).
Danach ist der Client `pending`.

Freigabe auf dem Admin-Rechner:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve --zone default <client-id>
```

Optional kann die Freigabe für diesen Client einen höheren Start-Trust setzen: `client approve --zone default --trust 0.5 <client-id>`.
Der Wert muss größer als 0 und höchstens `max_trust` der Zone sein, und er braucht die Rolle Admin (ein Operator
erhält mit `--trust` den Fehler 403). Ohne ihn gilt das `trust.initial_trust` der Zone. Einen höheren Wert nur für
einen Host verwenden, den Sie kontrollieren und voll vertrauen (zum Beispiel ein eigener Server in einer Zone mit
einem Host): Der Client trägt ab dem ersten Signal mehr Gewicht, ein kompromittierter Client richtet deshalb mehr
Schaden an, bis er erkannt und gesperrt wird. Die API-Entsprechung ist das optionale Feld `trust` im Body von
`POST /api/v1/zones/{zone}/clients/{client}/approve`. Mit `--expect-address 203.0.113.7` (API: Feld `expected_address` im selben Body) wird die Freigabe mit 409 abgelehnt, und der Client bleibt `pending`, wenn seine aktuelle Adresse nicht die geprüfte ist. Ohne diese Angabe bestätigt die Freigabe die Adresse, die der Client in dem Moment hat.

Weitere Befehle: `client suspend`, `client unsuspend`, `client remove`, `client dry-run` (je `--zone <zone> <client-id>`).

`client unsuspend` hebt eine Sperrung auf (409, wenn der Client nicht gesperrt ist). Der Client wird wieder `wartend`, behält Schlüssel und Vertrauen und muss mit `client approve` neu freigegeben werden, einschließlich der Adressprüfung. Die vor der Sperrung gemerkte Adresse wird vergessen: Eine Freigabe bestätigt nur eine seit dem Entsperren gesehene Adresse. Solange sich der Client nicht erneut meldet, wird `--expect-address` abgelehnt und eine einfache Freigabe bestätigt keine Adresse; `protect-address` bestätigt sie später. Die API ist `POST /api/v1/zones/{zone}/clients/{client}/unsuspend`; das Panel zeigt für gesperrte Clients den Knopf *Entsperren* mit der üblichen zweistufigen Bestätigung.

#### Bestätigung einer geänderten Client-Adresse

Ein Client, der von einer neuen Adresse aus verbindet (ein Proxy, eine geänderte IPv6-Adresse), hebt bestehende
Sperren nicht auf. Die neue Adresse schützt nur Sperren, die ab dann entstehen. Decken aktive Sperren der Zone die
neue Adresse ab, schreibt der Master den Audit-Alarm `alarm.client_address_changed`, und die Client-Liste zeigt, dass
sich die Adresse geändert hat und die bestehenden Sperren bleiben. Bestätigen Sie die Adresse erst, wenn Sie geprüft
haben, dass sie wirklich zu diesem Client gehört:

```sh
swarmblockctl client protect-address --zone default --address 203.0.113.9 <client-id>
```

Das Panel bietet dasselbe als Button „Adresse bestätigen“ in der Client-Liste (nur solange der Alarm offen ist).
Die API-Entsprechung ist `POST /api/v1/zones/{zone}/clients/{client}/protect-address` mit dem Body `{"address": "203.0.113.9"}`.
Die Rolle ist `operator`, wie für die Freigabe von Clients und die Änderung von Zonen-Allowlists. Die Adresse muss die
aktuelle Adresse des Clients sein; ist der Client inzwischen weitergezogen, schlägt der Aufruf mit 409 fehl. Lesen Sie
dann die aktuelle Adresse und bestätigen Sie erneut. Abgedeckte Sperren werden danach um die Adresse geschnitten oder
zurückgezogen, und die Rücknahmen gehen an die Peers.
Vor dem Bestätigen zeigt das Panel die bisher bestätigte Adresse (falls vorhanden) und die Anzahl der Sperren, die die
Adresse abdecken. Die Bestätigung schützt nur, solange der Client an dieser Adresse ist: zieht er weiter, sind seine
Sperren dort nicht mehr geschützt, und sie sind es wieder, sobald er zurückkehrt. Prüfungen geänderter Adressen laufen
je Client höchstens alle 10 Minuten, der Audit-Eintrag wird je Client höchstens einmal pro Stunde geschrieben. Eine Rückkehr zur bestätigten Adresse schneidet die dort stehenden Sperren erneut automatisch, unter demselben Rate-Limit. Adressen, die das Rate-Limit übersprungen hat, werden bei der nächsten Prüfung nach dem Intervall geprüft; dieses Gedächtnis wird bei einem Neustart nicht übernommen.

### 8.4 Enforcer-Konfiguration `/etc/swarmblock/enforcer.toml`

Der Enforcer lehnt die Datei ab, wenn sie Symlink, gruppen-/weltbeschreibbar, nicht root/Enforcer-eigen
oder im Besitz des Daemon-Benutzers ist (`chown root:root`, Modus 0644). Unbekannte Schlüssel werden
abgelehnt.

```toml
zone_id = "default"                                   # Pflicht
client_id = "<client-id aus enroll>"                  # Pflicht
master_public_key_file = "/etc/swarmblock/master.pub" # Pflicht (root-eigen)
master_endpoints = ["192.0.2.10:7443"]                # Pflicht, mindestens eine IP (Never-Block-Menge)
allowlist = ["192.0.2.0/24"]
backend = "nftables"          # nftables (Standard) | iptables | ufw (experimentell)
dry_run = true                # lokaler Schalter; für die Einführungsphase empfohlen
# dry_run_max_secs = 86400
# state_dir = "/var/lib/swarmblock-enforcer"          # Rollback-Schutz (Standard)

[ipc]
peer_uid = 998                # UID des Benutzers "swarmblock" (id -u swarmblock)
# peer_gid = 998
# socket_path = "/run/swarmblock/enforcer.sock"       # Standard

[limits]                      # optional, Standardwerte
# max_set_entries = 100000
# max_decisions = 100000
# max_parts = 4096
# max_wide_blocks = 16

[immediate]                   # optional: Obergrenzen für Sofortsperren
# max_ttl_secs = 3600
# rate_limit = 20
# rate_period_secs = 60
# max_active = 1000

# [binaries]                  # absolute Pfade; Standard: /usr/sbin/nft, ipset, iptables, ip6tables, ufw
```

Weitere optionale Schlüssel: `dry_run_alarm_interval_secs`, `master_silence_secs`, `tick_secs`,
`protect_refresh_secs`. `master_endpoints` akzeptiert **nur IP-Literale** (kein Hostname): der Enforcer
hat kein DNS, ein Hostname ist ein Konfigurationsfehler. Den Master-Hostnamen aus `client.toml`
(`master.addr`) löst der Client-Daemon auf und meldet die Adressen beim Start an den Enforcer. Bis der
Enforcer sie annimmt, wiederholt er den Versuch alle 10 Sekunden; danach meldet er alle 10 Minuten neu. Nach
einem fehlgeschlagenen Versuch (etwa bei einem Neustart des Enforcers) wird nach 10 Sekunden erneut gemeldet.
Der Enforcer schützt die Adressen automatisch und hält sie nur im Speicher. Schlägt die Auflösung fehl, behält
der Enforcer die zuletzt gemeldete Menge. Bei `backend = "ufw"` muss `limits.max_set_entries` höchstens 1000 sein (`MAX_ENTRIES` in `enforcer/ufw.rs`); der Standardwert 100000 wird bei der Konfigurationsprüfung abgelehnt. Mit iptables/ipset oder ufw sind
Anpassungen der systemd-Unit nötig (siehe Kommentare am Ende von
`swarmblock-enforcer.service`; ufw ist mit dem gehärteten Profil nicht unterstützt).

### 8.5 Szenario-Paket

`scenario_package` ist ein protobuf-kodiertes `Signed`, dessen Payload eine TOML-Datei mit
Szenarien ist und die hybrid (Ed25519 + ML-DSA-65, Kontext `swarmblock-scenario-set-v1`) vom
**Master-Signaturschlüssel** signiert sein muss. Der Daemon prüft Größe (max. 1 MiB), Key-ID,
Signatur, Inhalt und Versionsmonotonie und bricht beim Start ab, wenn die Datei fehlt oder ungültig
ist.

Erzeugen und signieren Sie das Paket auf dem Master-Host. Die Standardszenarien liegen in
`scenarios/default.toml` (die Eingabe enthält nur `[[scenario]]`-Tabellen; `version` und `issued_at`
setzt das Werkzeug):

```sh
# Prüfen mit den Client-Regeln, mit dem Master-Schlüssel signieren, atomar schreiben
swarmblock-master scenario sign --config /etc/swarmblock/master.toml \
    --input scenarios/default.toml --output scenarios.pkg [--version N]

# Paket prüfen, wie es der Client tut
swarmblock-master scenario verify --config /etc/swarmblock/master.toml --input scenarios.pkg
```

`--version` ist standardmäßig die aktuelle Unix-Zeit; Clients lehnen Versionen unterhalb der zuletzt
akzeptierten ab. Kopieren Sie das Paket manuell auf den Client-Host, an den Pfad, der in `client.toml` als
`scenario_package` konfiguriert ist (etwa `/etc/swarmblock/scenarios.pkg`). Der Daemon lädt es bei `SIGHUP`
oder wenn sich die Datei ändert neu.

Das TOML-Format (Felder `version`, `issued_at`, `[[scenario]]` mit `name`, `description`, `sources`,
`patterns`, `ip_field_trust`, `transport`, `requires_tcp_handshake`, `protocol`, `xff`, `threshold`,
`window_secs`, `distinct_users`, `distinct_paths`, `severity`, `unambiguous`, `ipv6_scope`) ist im
Kopf von `crates/swarmblock-client/src/scenario.rs` und in [scenarios/README.de.md](../../scenarios/README.de.md)
dokumentiert. Eine unsignierte lokale Datei wird nur über `allow_unsigned_local_scenarios` akzeptiert, das in
der Client-Konfiguration **nicht** vorgesehen ist (nur als API-Parameter vorhanden).

### 8.6 Dienste starten und prüfen

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer swarmblockd
systemctl status swarmblock-enforcer swarmblockd
journalctl -u swarmblock-enforcer -u swarmblockd -f
```

Der Daemon hängt per `Requires=` am Enforcer. Prüfen:

```sh
sudo nft list table inet swarmblock          # Tabelle swarmblock, Sets blocklist_v4/blocklist_v6, Chains input/forward
sudo nft list set inet swarmblock blocklist_v4
# iptables-Backend:  sudo ipset list swarmblock4   (und swarmblock6)
swarmblockctl client list --zone default     # Status active, last_seen
swarmblockctl decision list --zone default
```

Im Dry-Run bleibt das Set leer; im Log erscheint der periodische Dry-Run-Alarm. Mit
`swarmblockctl decision block --zone default 203.0.113.50 --ttl 1h --reason test` kann der Weg
getestet werden (im Dry-Run erscheint der Eintrag im Master, aber nicht im nft-Set).

Status des Enforcers (nur lesend, eine Anfrage über seinen lokalen Socket):

```sh
sudo -u swarmblock swarmblock-client status --config /etc/swarmblock/client.toml
```

Der Enforcer lässt nur seinen konfigurierten Peer-Benutzer zu (`ipc.peer_uid` in `enforcer.toml`, hier der
Dienstbenutzer `swarmblock`); der Befehl muss deshalb als dieser Benutzer laufen, root wird ebenfalls abgewiesen.
`client.toml` muss für diesen Benutzer lesbar sein. Exit-Code 0 bedeutet, dass der Enforcer geantwortet hat, unabhängig
von aktiven Alarmen; jeder andere Exit-Code heißt, dass er nicht erreicht werden konnte oder die Anfrage abgelehnt hat,
und die Meldung nennt den Benutzer, als dem der Befehl laufen muss. `--json` gibt dieselben Daten als ein JSON-Objekt
aus. Beispielausgabe (Zähler gekürzt):

```text
backend: nftables
dry run: inactive
dry run sources: none
alarms: none
blocklist state: valid
blocklist version: 42
local immediate blocks: 0
protected entries: 17
additionally protected master addresses: none
counters:
  immediate_blocked: 0
  immediate_rejected_invalid: 0
  ...
  peers_rejected: 0
```

### 8.7 Enforcer-Bericht am Master und Alarme

Bei jedem Heartbeat fragt der Daemon seinen Enforcer nach dem Status und sendet dem Master einen Bericht: Zähler,
Zustand (Backend, Dry-Run, Listenversion, Fallback, Liste abgelaufen) und die letzten 20 Fälle. Der Bericht fährt im
ohnehin gesendeten Heartbeat mit; es entstehen keine zusätzlichen Anfragen. Aufbau:
[ARCHITECTURE 2.4](ARCHITECTURE.md#24-enforcer-bericht-im-heartbeat).

Wo er zu sehen ist:

* Panel, Seite **Clients**, Spalte „Enforcer“: einzeilige Zusammenfassung; aufklappen für Zähler, Zustand und Fälle.
* CLI: `swarmblockctl client show --zone default <client-id>` (mit `--json` das Rohobjekt).
* REST: `GET /api/v1/zones/{zone}/clients`, Felder `enforcer_report` und `enforcer_unreachable`.

Nur die Rolle `operator` und höher sieht den Bericht, also dieselbe Rolle, die die Adresse des Clients sieht. Viewer
erhalten keinen Bericht.

Die Alarme sind Audit-Einträge (`alarm.<Bedingung>`, Akteur `system`) und zählen in
`swarmblock_enforcer_alarms_total`. Ein Client löst einen bestimmten Alarm höchstens einmal pro Stunde aus.

| Bedingung | Bedeutung | Was prüfen |
|---|---|---|
| `enforcer_unreachable` | Der Daemon hat vom Enforcer keinen Status erhalten; der Heartbeat kam ohne Bericht. | `systemctl status swarmblock-enforcer`, den Socket und das Log des Enforcers. |
| `list_expired_or_fallback` | Die signierte Liste ist abgelaufen, oder seit dem Start ist keine gültige Liste eingegangen; die Sperren der zuletzt gültigen Liste werden bis zu ihrem eigenen Ablauf erzwungen. | Die Verbindung zum Master und ob der Master Snapshots ausliefert. |
| `rejected_entries` | Beim letzten Abgleich wurden Einträge nicht durchgesetzt (Teilbudget oder Limit breiter Blöcke). | Die Fälle im Panel oder in der CLI; `max_parts` oder `max_wide_blocks` erst nach Prüfung erhöhen. |
| `dry_run_unrequested` | Dry-Run ist auf dem Client aktiv, der Master fordert ihn aber nicht (kein Master-, Zonen- oder Client-Schalter wirkt). Das Startwarten auf das erste Steuerungs-Frame (`awaiting-control`) zählt nicht. Häufig ein lokales `dry_run = true` in `enforcer.toml`. | `enforcer.toml`. Ist die scharfe Durchsetzung gewollt, den lokalen Schalter entfernen und den Enforcer neu starten. |
| `enforcer_awaiting_control` | Der Client wartet seit mehr als 15 Minuten ohne Steuerungs-Frame (`awaiting-control`) im Fail-safe-Dry-Run; gezählt ab dem ersten Bericht, der dies zeigte. | Die Verbindung des Clients zum Master und sein Log. |
| `enforcer_report_invalid` | Der Master hat fünf Berichte des Clients in Folge verworfen. | `swarmblock_enforcer_reports_dropped_total{reason}` und das Log des Clients. |

Berichte, die die Prüfung nicht bestehen, werden verworfen und in `swarmblock_enforcer_reports_dropped_total{reason}`
gezählt (Gründe: `missing`, `backend`, `dry_run_sources`, `too_many_cases`, `kind`, `prefix`, `decision_id`, `time`). Der
Heartbeat gelingt trotzdem. Ein Fall mit unplausibler Zeit wird nur übersprungen und in
`swarmblock_enforcer_cases_skipped_total` gezählt; der Rest des Berichts bleibt erhalten. Eine Heartbeat-Anfrage größer
als 16 KiB wird vor dem Dekodieren abgewiesen, mit gRPC-Status `RESOURCE_EXHAUSTED`, und in
`swarmblock_heartbeat_rejected_total{reason="too_large"}` gezählt. Der Master hält nur den letzten gültigen Bericht, im
Speicher: Nach einem Neustart des Masters zeigt das Panel keinen Bericht bis zum nächsten Heartbeat mit Bericht. Das
Sperren oder Entfernen eines Clients verwirft seinen Bericht und den Alarmzustand.

---

## 9. Remote-Bouncer

Der Bouncer holt die Blockliste wie ein Client (mTLS, Subscribe) und gleicht Ziele ab.
Er läuft unprivilegiert (`swarmblock-bouncer` Benutzer, Unit
`crates/swarmblock-bouncer/packaging/systemd/swarmblock-bouncer.service`) oder als Image
`swarmblock-bouncer`.

1. Token erzeugen: `swarmblockctl token create --zone default --kind bouncer --ttl 15m`.
2. Konfiguration `/etc/swarmblock/bouncer.toml` (Vorlage `crates/swarmblock-bouncer/examples/bouncer.toml`):

```toml
state_dir = "/var/lib/swarmblock-bouncer"
dry_run = false                       # lokaler Dry-Run-Schalter
allowlist = ["203.0.113.0/24"]        # wird nie gesperrt
never_block = ["198.51.100.7"]        # Admin-Netze, Master, eigene Egress-Adressen
sync_interval_secs = 30

[master]
url = "http://master.example.com:7443"
addr = "master.example.com:7443"
```

3. Enrollment (Konfiguration/State gehören dem Bouncer-Benutzer; kein root nötig):

```sh
sudo -u swarmblock-bouncer swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file bouncer.token
swarmblockctl client list --zone default                     # listet auch Bouncer
swarmblockctl client approve --zone default <bouncer-id>
```

4. Ziele (`[[targets]]`, mehrere möglich). Zugangsdaten stehen nie in der TOML, sondern in Dateien
   (Modus 0600), die vor jedem Abgleich neu gelesen werden:

| `type` | Pflichtschlüssel | Optional | Credential-Datei |
|---|---|---|---|
| `cloudflare` | `name`, `account_id`, `list_id`, `api_token_file` | `max_entries`, `api_base` | API-Token |
| `aws_waf` | `name`, `region`, `ipset_v4 = { name, id }` | `scope` (Standard `REGIONAL`), `ipset_v6`, `credentials_file`, `max_entries`, `endpoint`, `take_ownership` | AWS-Zugangsdaten (SigV4) |
| `opnsense` | `name`, `base_url`, `alias`, `api_credentials_file` | `ca_file`, `max_entries` | API-Key/Secret (HTTP Basic) |

Besonderheiten: Cloudflare behandelt nur Einträge mit Kommentar `swarmblock` als eigen; fremde
Einträge werden nicht angefasst (nur gezählt). AWS WAF: `UpdateIPSet` ersetzt das ganze Set; ist es
nicht leer und nicht vom Bouncer zuletzt geschrieben, bricht das Ziel ab, bis
`take_ownership = true` gesetzt wird. OPNsense: Der Alias muss vorher angelegt sein
(Host/Netzwerk); je Abgleich höchstens eine begrenzte Zahl Änderungen.

> **Hinweis:** Die Ziel-Backends (Cloudflare, AWS WAF, OPNsense) sind **gegen echte APIs ungetestet**
> (Tests laufen gegen Mock-Server). Erst in einer Testumgebung/Dry-Run prüfen.

5. Pull-Endpunkt (optional) für Reverse-Proxys/Agents:

```toml
[pull]
listen = "0.0.0.0:8443"
cert_file = "/etc/swarmblock/pull.crt.pem"
key_file = "/etc/swarmblock/pull.key.pem"
token_file = "/etc/swarmblock/pull.tokens"   # ein Bearer-Token je Zeile, >= 32 Zeichen
allowed_networks = ["10.0.0.0/8"]
rate_limit_per_min = 60
max_connections_per_ip = 16

[metrics]
listen = "127.0.0.1:9199"
```

Endpunkte: `GET /v1/snapshot` (signiert, protobuf), `GET /v1/deltas?from=N` (signiert),
`GET /v1/blocklist.txt` (Text, eine CIDR je Zeile, unsigniert; Konsument vertraut dem Bouncer).
Authentifizierung: `Authorization: Bearer <Token>` aus `pull.tokens`. TLS-Zertifikat und -Schlüssel
(PEM) stellen Sie selbst bereit.

6. Start: `systemctl enable --now swarmblock-bouncer` bzw. `swarmblock-bouncer run --config … [--reset-rollback-state]`.
   `--reset-rollback-state` nur bewusst (z. B. nach Master-Reset): löscht die Versionsdatei.

---

## 10. Peering zweier Master

Beide Master (A und B) brauchen: eindeutige `master_id`, `peer_listen` und `[peer] public_endpoint`
(sowie Erreichbarkeit der Peer-Ports untereinander):

```toml
peer_listen = "0.0.0.0:7445"

[peer]
public_endpoint = "master-a.example.com:7445"   # kommt ins Peer-Angebot
# tls_server_name = "master-a.example.com"      # Standard: erster Eintrag aus server_names
```

(Weitere Schlüssel der Tabelle `[peer]`: siehe `examples/master.toml`.) Das Master-Zertifikat braucht
`serverAuth` und `clientAuth`; ältere Zertifikate stellt `run` beim nächsten Start selbst neu aus.

Ablauf (auf **beiden** Seiten durchführen, da Pinning bilateral ist):

1. Peer-Angebot exportieren (öffentlich, nicht geheim):
   ```sh
   swarmblock-master peer export --config /etc/swarmblock/master.toml > offer-a.txt
   ```
   Die Fingerprints (CA-Fingerprint, Master-Key-ID, Zertifikat-Fingerprint informativ) stehen auf stderr.
2. Datei an den anderen Betreiber geben; **Fingerprints out-of-band abgleichen** (Telefon, Signal,
   persönlich). Das ist die einzige Echtheitsprüfung.
3. Import auf dem anderen Master (nur `admin@master`), mit restriktiven Voreinstellungen
   (`peer`, `untrusted`, kein Senden, Empfang `none`), die Sie bewusst öffnen:
   ```sh
   swarmblockctl peer add offer-a.txt \
     --role peer --trust-level trusted \
     --send-enabled true --receive-mode observe \
     --operator-id betreiber-a \
     --accept-policy accept.json --forward-policy forward.json
   ```
   `accept.json` (Annahme; ohne Eintrag wird nichts angenommen):
   ```json
   { "scenarios": ["ssh-bruteforce"], "max_ttl_secs": 86400, "min_score": 0.0,
     "min_trust_level": "observer", "target_zones": ["default"] }
   ```
   `forward.json`: `{ "only_local": true, "min_score": 0.0, "scenarios": ["ssh-bruteforce"], "max_ttl_secs": 86400 }`.
   Manuelle Blocks haben kein Szenario; sie werden unter dem Pseudo-Szenario `"manual"` geprüft.
   Sie werden nur angenommen, wenn `"manual"` in `accept.json` steht, und nur weitergeleitet, wenn `forward.json` `"manual"` erlaubt (leere Liste: keine Einschränkung).
   Optional `--rate-limits <JSON>` (Schlüssel: `messages_per_minute`, `message_burst`,
   `verify_per_minute`, `verify_burst`, `max_message_bytes`, `max_new_decisions_per_hour`,
   `max_covered_addresses`), `--disabled` (importieren, aber nicht aktivieren), `--trust-score <f64>`.
   Auch möglich per Panel (Seite „Peers“, mit Fingerprint-Anzeige und Pflicht-Checkbox) oder REST
   (`POST /api/v1/peers`).
4. Prüfen und verwalten:
   ```sh
   swarmblockctl peer list
   swarmblockctl peer show <peer-id>
   swarmblockctl peer update <peer-id> --receive-mode apply   # erst nach Beobachtung
   swarmblockctl peer disable <peer-id>   # trennt Streams
   swarmblockctl peer enable <peer-id>
   swarmblockctl peer withdraw <peer-id>  # Not-Aus: zieht übernommene Decisions zurück
   swarmblockctl peer remove <peer-id>    # Schlüssel kommt auf die Sperrliste
   swarmblockctl peer remove <peer-id> --keep-key   # nur vorläufig: Schlüssel bleibt gültig
   ```

Hinweise:

- **Wer verbindet:** die Seite mit der lexikografisch kleineren `master_id`; die andere akzeptiert nur.
  Beide Seiten müssen den Peer importiert haben.
- **Empfangsmodi:** `apply` (übernimmt nach Quorum), `observe` (nur anzeigen), `none` (verwerfen).
  Zum Einstieg `observe`. Das Quorum auf Peer-Ebene (`k_peer`, `t_peer`, …) steht in der Zonen-Policy
  (Abschnitt `peer`).
- **`operator_id`:** Beiträge desselben Betreibers zählen als **eine** Stimme. `receive_mode = apply`
  ohne `operator_id` nur für manuell als vertrauenswürdig geprüfte Peers; die API warnt und schreibt
  einen Audit-Hinweis `peer.warning`.
- **Trust:** Stufen `untrusted`, `observer`, `trusted`, `core`; `min_trust_level` der Annahme-Policy
  filtert danach. Rollen: `peer`, `upstream_community`, `downstream_submaster` (die Community-/Sub-
  Master-Logik ist nur mit `[community] enabled` aktiv, siehe STATUS.md).
- **Community-Mitgliedschaft (`upstream_community`):** Ein Sub-Master pinnt den Community-Master mit dieser
  Rolle. Der Community-Master sendet Block-Decisions erst, nachdem sein eigenes Unabhängigkeits-Quorum `k_c`
  sie bestätigt hat (und nach der Canary-Phase). In der Zonen-Policy wird `peer.k_peer` (Standard 2) normalerweise
  weiterhin verlangt; bei nur einem Community-Upstream bleibt eine solche Decision daher pending. `k_peer = 1`
  würde das ermöglichen, gilt dann aber auch für alle gewöhnlichen Peers. Damit das Community-Quorum in einer Zone
  allein zählt, setzen Sie `"community_counts_as_quorum": true` im Abschnitt `peer` der Zonen-Policy (Standard
  `false`). Schalten Sie es nur ein, wenn diese Zone dem Quorum der Community-Betreiber vertrauen soll: Eine vom
  Community-Master bestätigte Decision wird dann allein übernommen. Eine Community-Decision zählt nur dann allein,
  wenn alle folgenden Bedingungen erfüllt sind:
  - der Sender hat die Rolle `upstream_community`;
  - der Origin ist der Sender selbst (nicht weitergeleitet, keine Provenance-Hops);
  - die Decision ist nicht `single_source`;
  - Quelle Community und Aktion Block;
  - das Gewicht des Senders (`base_weight`: sein Trust-Score, durch Strafen gesenkt, höchstens der des Origin) erreicht
    mindestens `peer.t_peer` der Zone (Standard `1.0`).

  Darunter gilt der normale Quorum-Pfad; ein bestrafter Community-Peer zählt so nie allein. Annahme-Policy,
  `min_score`, Allowlists und Never-Block bleiben in Kraft. Canary-Decisions (`observe`) und Decisions anderer Peers
  zählen nie allein. Der Grund der Übernahme steht im Audit-Eintrag `peer.decision_applied` (Feld `adoption`:
  `peer_quorum` oder `community_counts_as_quorum`).
- **Manuelle Blocks:** Schmale manuelle Blocks (bis /24 bzw. /64) gehen an Peers mit `send_enabled` und
  werden dort als `single_source` gewertet, also nie allein für eine Übernahme. Breite Admin-Blocks
  (`admin_wide`) verlassen den Master dagegen nie. Wird ein geteilter Block entfernt, wird die Rücknahme an die Peers gesendet.
  Das gilt auch für Allowlist-Änderungen: Das ursprüngliche Original wird zurückgenommen, ausgeschnittene Teile werden als neue Decisions gesendet.
- **Vorläufig entfernen:** Mit `--keep-key` (API: `DELETE /api/v1/peers/{id}?keep_key=true`) wird der Peer entfernt, ohne seinen Schlüssel zu sperren; ein erneuter Import desselben Schlüssels ist danach möglich. Ohne die Option bleibt der Schlüssel gesperrt.
- **Bestätigte Decisions prüfen:** Der Community-Admin sieht solche Prüffälle in `GET /api/v1/community` am Feld `review_needed: true` (im Panel als „Prüfung nötig“). Sie bleiben aktiv, bis der Admin sie zurückzieht. Das geht über `POST /api/v1/community/decisions/{id}/withdraw` mit optionalem Feld `reason` oder im Panel über „Zurückziehen“ (Begründung und Bestätigung). Der Rückzug ist nur dem Master-Admin erlaubt, gilt für bestätigte und unbestätigte Decisions und entfernt sie aus der Verteilung; Beitragende verlieren dabei keinen Trust. Die ID ist die `observe_id` aus `GET /api/v1/community`. Antworten: 204 bei Erfolg, 404 bei unbekannter oder abgelaufener Decision (auch wenn die Community-Rolle nicht aktiv ist), 409, wenn sie bereits zurückgezogen ist, 403 für Nicht-Admins.
- **Nicht fertig:** Widerruf von Zertifikaten und Schlüsseln an Peers (siehe STATUS.md).

---

## 10a. Community-Master aufsetzen

Ein Community-Master stellt ein signiertes Schlüsselverzeichnis seiner Sub-Master (`downstream_submaster`) aus und
bestätigt eine Block-Decision erst, wenn mindestens `k_c` unabhängige Operatoren sie tragen. Sub-Master erhalten die
bestätigten Decisions als Upstream-Peer (`upstream_community`). Jeder Sub-Master entscheidet selbst über seine
Zonen-Policy, ob eine solche Decision allein zählt. Die Konsens-Logik steht in `crates/swarmblock-master/src/peer/consensus.rs`.

**Vor jeder Community-Decision müssen mindestens `k_c` unabhängige Operatoren** (verschiedene `operator_id`-Werte)
beteiligt sein. Ein einzelner Operator kann nie ein Quorum bilden.

1. **Voraussetzungen**
   - Eine eigene Master-Instanz für den Community-Master, mit eigenem `init` (eigene CA und Schlüssel; den
     Schlüsselspeicher eines Sub-Masters nicht kopieren).
   - `peer_listen` und `[peer] public_endpoint`, von allen Sub-Mastern erreichbar (siehe Abschnitt 10).
   - Je teilnehmendem Operator eine vereinbarte `operator_id`. Eine ASN-Gewichtung gibt es nicht (noch keine
     ASN-Datenbank); `operator_id` ist das einzige Unabhängigkeitskriterium.

2. **`[community]` auf dem Community-Master aktivieren.** Die Tabelle ist in `crates/swarmblock-master/examples/master.toml`
   beschrieben und in `crates/swarmblock-master/src/config.rs` (`CommunityConfig`) definiert. Nur `enabled = true` ist
   Pflicht; die übrigen Schlüssel sind mit ihren Standardwerten gezeigt:

   ```toml
   [community]
   enabled = true
   directory_validity = "7d"            # ausgestelltes Schlüsselverzeichnis; nach der Hälfte neu ausgestellt (Standard "7d")
   k_c = 3                              # unabhängige operator_id-Werte (Standard 3, Minimum 2)
   t_c = 1.0                            # Schwelle für die Summe der gewichteten Stimmen (Standard 1.0)
   max_weight_per_vote = 0.6            # Obergrenze je Stimme, muss < t_c sein (Standard 0.6)
   window = "1h"                        # Zeitfenster der Kandidatensammlung (Standard "1h")
   canary_period = "1h"                 # Beobachtung vor der Hochstufung, mindestens "10m" (Standard "1h")
   canary_required = true               # Hochstufung erst nach Zustellung an einen Canary-Peer (Standard true)
   k_dispute = 3                        # 2 <= k_dispute <= k_c (Standard 3)
   t_dispute = 0.8                      # muss > max_weight_per_vote sein (Standard 0.8)
   max_new_per_hour = 200               # neue Community-Decisions je Stunde (Standard 200)
   max_new_per_operator_per_hour = 50   # je operator_id und Stunde (Standard 50)
   max_covered_addresses = 20000        # abgedeckte Adresseinheiten aktiver Decisions (Standard 20000)
   allowlist_file = "/etc/swarmblock/community-allowlist.txt"  # Suchmaschinen, CDNs, Root-Server, Resolver
   ```

   Weitere Schlüssel mit Standardwerten: `single_source_weight` (0.1; höchstes Gewicht eines `single_source`-Beitrags),
   `max_candidates` und `max_decisions` (je 10000), `max_ttl` ("24h"), `dispute_pause` ("30m"), `dispute_pause_max`
   ("24h"), `dispute_min_trust` (0.2), `dispute_max_per_hour` (10), `auto_dispute` (true; gilt auch auf Sub-Mastern),
   `withdraw_cooldown` ("24h"), `penalize_contributors_on_withdraw` (true), `allowlist` (Liste von CIDR-Netzen).

   Der Master lehnt die Konfiguration ab, wenn `k_c < 2`, `k_dispute < 2` oder `k_dispute > k_c`, `max_weight_per_vote >= t_c`,
   `t_dispute <= max_weight_per_vote`, `canary_period < 10m` oder `dispute_pause_max < dispute_pause` gilt.
   Die Community-Allowlist besteht aus den reservierten und privaten Netzen (eingebaut) plus `allowlist` und
   `allowlist_file`. Suchmaschinen, CDNs, Root-Server und große Resolver sind nicht eingebaut: Pflegen Sie sie dort.
   Ohne eines von beiden warnt der Master beim Start. Die Datei wird alle 5 Minuten neu eingelesen.

3. **Peer-Angebote austauschen und den Community-Master pinnen.** Vergleichen Sie die Fingerprints außerhalb des
   Systems, wie in Abschnitt 10.
   - Auf dem Community-Master das Angebot exportieren:
     ```sh
     swarmblock-master peer export --config /etc/swarmblock/master.toml > offer-community.txt
     ```
   - Auf jedem Sub-Master mit der Rolle `upstream_community` importieren. Der Sub-Master muss an ihn senden (seine
     Decisions gehen nach oben zum Community-Master) und startet mit dem Empfangsmodus `observe`:
     ```sh
     swarmblockctl peer add offer-community.txt \
       --role upstream_community --send-enabled true --receive-mode observe
     ```
   - Auf dem Community-Master jeden Sub-Master mit der Rolle `downstream_submaster`, einer eigenen `--operator-id` und
     aktivem Senden importieren. Beginnen Sie mit dem Empfangsmodus `observe`. Nur Sub-Master mit dem Empfangsmodus
     `apply` zählen zum Quorum:
     ```sh
     swarmblockctl peer add offer-submaster-a.txt \
       --role downstream_submaster --operator-id betreiber-a \
       --send-enabled true --receive-mode observe
     ```
   - Setzen Sie `--canary true` auf mindestens einem Sub-Master (nur die Rolle `downstream_submaster` akzeptiert es).
     Canary-Peers erhalten neue Decisions zuerst als `observe`; bei gesetztem `canary_required` wartet die Hochstufung auf sie.
   - Nach der Beobachtung auf `apply` umstellen:
     ```sh
     swarmblockctl peer update <peer-id> --receive-mode apply
     ```
   - Der Community-Master stellt ein signiertes Schlüsselverzeichnis seiner Sub-Master aus (mit deren `operator_id`) und
     sendet es über die Peer-Verbindung. Die Sub-Master brauchen dafür keinen manuellen Schritt.

4. **Vertrauen und Annahme-Policy.** Ein Import beginnt mit dem Vertrauensniveau `untrusted` und dem Trust-Score `0.0`;
   eine Stimme wiegt so viel wie der Trust-Score ihres Senders. Das Vertrauen setzen Sie von Hand:
   ```sh
   swarmblockctl peer update <peer-id> --trust-level trusted --trust-score 0.8
   ```
   - Auf dem Community-Master wiegt jede Stimme höchstens `max_weight_per_vote` (0.6). Die gewichteten Stimmen müssen
     sich zu mindestens `t_c` (1.0) summieren und von mindestens `k_c` Operatoren stammen. Sub-Master mit Vertrauen 0
     tragen nichts bei.
   - Auf einem Sub-Master zählt eine Community-Decision nur dann allein, wenn das Vertrauen des Community-Masters
     mindestens `peer.t_peer` (Standard `1.0`) beträgt und `community_counts_as_quorum` für die Zone gesetzt ist
     (siehe den Punkt „Community-Mitgliedschaft“ in Abschnitt 10). Heben Sie das Vertrauen des Community-Peers nur an,
     wenn Sie das wollen.
   - Die Annahme-Policy eines Sub-Masters (`--accept-policy`, Abschnitt 10) bestimmt, was übernommen wird. Ohne Eintrag
     wird nichts angenommen; eine leere Liste `scenarios` nimmt nichts an. Spätere Änderungen des Vertrauens kommen aus
     der Vertrauensrückmeldung in `[peer]` (`trust_penalty`, `trust_gain`, `trust_floor`, `trust_cap`; Standard-Obergrenze 0.8).

5. **Optional, auf Sub-Mastern:** Setzen Sie `"community_counts_as_quorum": true` im Abschnitt `peer` der Zonen-Policy,
   nur wenn die Zone dem Quorum der Community-Betreiber vertrauen soll (siehe Abschnitt 10).

6. **Prüfen, ob es funktioniert**
   - `swarmblockctl community status` zeigt offene Kandidaten, Canary- und verteilte Decisions sowie Disputes. Dieselbe
     Sicht liegt unter `GET /api/v1/community` und auf der Panel-Seite **Community** (Rolle `viewer` oder höher).
   - `swarmblockctl peer list` und `swarmblockctl peer show <peer-id>` zeigen Verbindungszustand, Rolle, Empfangsmodus und Vertrauen.
   - Audit-Einträge auf dem Community-Master: `community.key_directory_issued`, `community.decision_created`,
     `community.decision_promoted`, `community.decision_confirmed`, `community.decision_withdrawn`, `community.dispute`.
     Auf einem Sub-Master: `peer.key_directory_accepted`, `peer.decision_observed`, `peer.decision_applied` (Feld `adoption`:
     `peer_quorum` oder `community_counts_as_quorum`), `peer.decision_dropped`.
   - Metriken: Eine community-spezifische Metrik gibt es nicht. Verwenden Sie `swarmblock_peer_connected`,
     `swarmblock_peer_decisions_received_total`, `swarmblock_peer_decisions_sent_total`,
     `swarmblock_peer_decisions_applied_total` und `swarmblock_peer_messages_dropped_total`.

7. **Häufige Probleme**

   | Symptom | Ursache und Prüfung |
   |---|---|
   | Gar keine Community-Decision | Weniger als `k_c` verschiedene `operator_id`-Werte mit Gewicht. Prüfen Sie die `operator_id` jedes Downstream-Peers und dass sein Empfangsmodus `apply` ist. |
   | Decision bleibt auf einem Sub-Master pending | Die Zone verlangt weiterhin `peer.k_peer`. Eine Community-Decision allein braucht `community_counts_as_quorum` und ein Community-Vertrauen von mindestens `t_peer`. `observe`-Decisions zählen nie allein. |
   | Hochstufung findet nicht statt | Alarm `community_no_canary_peers`: kein verbundener Sub-Master mit `canary = true` oder keine verifizierte Zustellung an einen solchen. |
   | Kandidaten abgelehnt | `community_limit` (stündliche oder Abdeckungs-Limits), `community_allowlisted` (Ziel steht in der Community-Allowlist), `cooldown` (Ziel wurde durch ein Dispute-Quorum zurückgezogen; warten Sie `withdraw_cooldown` ab), `scenario_disagreement` (kein Szenario, das allen Beiträgen gemeinsam ist). |
   | Bestätigte Decision in Prüfung | Audit `community.dispute_review` und Alarm: Ein Administrator entscheidet mit `POST /api/v1/community/decisions/{id}/withdraw` (siehe den Absatz zur Prüfung in Abschnitt 10). |
   | Decisions zurückgezogen | Grund `submaster_removed`: Ein Sub-Master wurde deaktiviert, entfernt oder ist nicht mehr im Empfangsmodus `apply`. |
   | Warnung beim Import oder Update | `peer.warning`: Empfangsmodus `apply` ohne `operator_id`. |
   | Peer verbindet sich nicht | Die Seite mit der lexikografisch kleineren `master_id` wählt die Verbindung. Beide Seiten müssen einander importiert haben. Ein geändertes Angebot oder ein Fingerprint-Konflikt heißt: Fingerprints erneut vergleichen. |

Kleine Master, die einer Community über einen Access-Master beitreten (`swarmblockctl community join`), sind eine eigene
Rolle und von diesem Ablauf nicht erfasst. Zum Access-Portal siehe Abschnitt 11a.

---

## 11. Betrieb

### 11.1 Metriken und Health

Der Master liefert auf `metrics_listen` (Standard `127.0.0.1:9464`) `GET /metrics` (Prometheus; mit
`metrics_token_file` als Bearer-Token) und `GET /healthz` (nur `ok`, ohne Token). Beispiele für
Metriken: `swarmblock_signals_accepted_total`, `swarmblock_decisions_created_total`,
`swarmblock_snapshots_sent_total`, `swarmblock_deltas_sent_total`, `swarmblock_enrollments_total`,
`swarmblock_streams_active`, `swarmblock_dry_run_active{scope="master"}`, `swarmblock_peer_connected`,
`swarmblock_peer_decisions_applied_total`, `swarmblock_job_runs_total`. Metriken tragen nie IP-
Adressen als Label. Der Bouncer hat einen eigenen Metrik-Listener (`[metrics] listen`). Die
Admin-API bietet `GET /api/v1/health`, `zone stats` (`swarmblockctl stats --zone Z [--since 1h]`) und
das Audit-Log (`swarmblockctl audit --limit 50`).

### 11.2 Backups

Zu sichern: `data_dir` (SQLite `master.db`, WAL-Modus, und der Keystore unter `<data_dir>/keys`
bzw. `[keystore] dir`), `master.toml`, und **getrennt** die Keystore-Passphrase. Für ein konsistentes
Backup den Master kurz stoppen oder die SQLite-Online-Backup-Funktion verwenden (`sqlite3
master.db ".backup …"`, im Dev-Image enthalten). Ohne Keystore und Passphrase kann ein Master nicht
wiederhergestellt werden; ein neuer Master hätte eine neue CA und neue Schlüssel, alle Clients müssten
neu enrollen. Clients: `state_dir` (Schlüssel, `state.db`) und `/etc/swarmblock/master.pub`.

### 11.3 Upgrades und Migrationen

Master und Client führen ihre SQLite-Migrationen (`crates/swarmblock-master/migrations/sqlite`,
`crates/swarmblock-client/migrations`) beim Öffnen der Datenbank automatisch aus (`sqlx::migrate!`).
Empfohlene Reihenfolge: Backup, Master aktualisieren und starten, dann Clients/Bouncer. Es gibt
keine dokumentierte Abwärtsmigration; Backup vor jedem Upgrade.

### 11.4 Schlüssel und Zertifikate (bekannte Einschränkungen)

- **Serverzertifikat des Masters:** Gültigkeit **365 Tage** (`SERVER_CERT_VALIDITY` in
  `crates/swarmblock-master/src/init.rs`), ausgestellt von der Master-CA. Der Master prüft es beim
  Start und danach alle `service.server_cert_check_interval` (Standard 6h): Liegt die Restlaufzeit
  unter `service.server_cert_renew_before` (Standard 30d), stellt er mit derselben CA ein neues
  Zertifikat mit **neuem TLS-Schlüssel** aus, legt Schlüssel (Keystore) und Zertifikat (Datenbank)
  ab und schreibt das Audit-Ereignis `master.server_cert_renewed`. **Hot-Reload:** Client-,
  Enrollment-, Peer- und Admin-Listener sowie neue ausgehende Peer-Verbindungen nutzen das neue
  Zertifikat ab dem nächsten Handshake, ohne Neustart; bestehende Verbindungen behalten das alte
  (ein exakt während des Austauschs laufender Handshake kann scheitern und wird vom Peer
  wiederholt). Clients und Peers pinnen CA und hybriden Schlüssel, nicht das Leaf. Metriken:
  `swarmblock_server_cert_expires_in_seconds`, `swarmblock_server_cert_renewals_total`.
- **Master-CA:** Gültigkeit **10 Jahre** (3650 Tage, `CertificateAuthority::generate`). Es gibt
  **keine CA-Rotation** (nicht Teil dieses Funktionsumfangs): Läuft die CA ab, müssen alle
  Teilnehmer neu enrollt werden (neue CA, neues Token mit neuem CA-Fingerprint); Peer-Import
  (`validate_ca_certificate`) lehnt abgelaufene CAs ab. Die TLS-Bibliothek wertet die Gültigkeit
  des Vertrauensankers selbst nicht aus – verlassen Sie sich nicht darauf. Der Master loggt ab
  90 Tagen Restlaufzeit eine Warnung (beim Start und alle 6h) und exportiert
  `swarmblock_ca_expires_in_seconds`; alarmieren Sie auf diese Metrik.
- **Client-/Bouncer-Zertifikate:** Gültigkeit `cert_validity_client` (Standard 7 Tage, 1h bis 90d).
  **Automatische Erneuerung:** Client und Bouncer erneuern, sobald die Restlaufzeit unter
  `master.renew_remaining_fraction` der Gesamtlaufzeit fällt (Standard 1/3, mit Jitter, bis zu 20 %
  früher). Sie erzeugen lokal einen neuen Ed25519-TLS-Schlüssel samt CSR und rufen `ClientService.Renew`
  auf dem normalen mTLS-Listener auf (Identität nur aus dem noch gültigen Zertifikat und dem Store; der
  CSR wird nur für den öffentlichen Schlüssel ausgewertet; Proof = hybride Signatur `CTX_RENEW` über
  `BLAKE3(csr) || TLS-Exporter`). Nur aktive, nicht widerrufene Teilnehmer; Mindestabstand
  `service.cert_renew_min_interval` (Standard 10 min) pro Client. Das neue Zertifikat wird atomar
  abgelegt (0600), die CA nur bei gleichem Fingerprint wie die gepinnte akzeptiert, danach verbindet
  sich der Daemon neu. Das alte Zertifikat bleibt als „vorherige Seriennummer“ bis zu seinem Ablauf
  gültig; Entfernen des Clients widerruft beide. Fehlschläge werden mit Backoff wiederholt (Warnung;
  Client: `DaemonStatus::cert_renewal_failures`, Bouncer: Metrik `cert_renewal_failures_total`).
  Ist das Zertifikat bei Start oder Reconnect abgelaufen, bricht der Daemon mit „re-enrollment is
  required“ ab (Zustandsverzeichnis entfernen, neu enrollen). Audit: `client.cert_renewed`; Metrik
  `swarmblock_cert_renewals_total{kind,result}`.
- **Master-Schlüssel-Rollover** (Key-Rollover mit Ankündigung durch den alten Schlüssel) ist nicht
  implementiert; ein neuer Master-Schlüssel erfordert neues Enrollment aller Teilnehmer.
- **Keystore-Passphrase** wechseln: kein Befehl vorhanden.
- Widerruf: Entfernen eines Clients/Peers setzt dessen Schlüssel auf die Sperrliste des Masters
  (Enrollment verhindert Wiederverwendung).

### 11.5 Sicherheitsbetrieb

API-Tokens befristet halten (höchstens 365d) und über `swarmblockctl api-token list|revoke <token-id>`
verwalten. Admin-API nur im Management-Netz erreichbar machen. `swarmblock-master user reset-totp`
beendet alle Sessions eines Benutzers.

---

## 11a. OIDC-Login am Access-Portal

Das Access-Portal (`[access.portal]`, siehe `examples/master.toml`) meldet Nutzer standardmäßig per
einmaligem E-Mail-Link an. Zusätzlich können Sie Anbieter mit OpenID Connect (OIDC) einbinden, etwa
Google, Microsoft Entra, GitLab oder Keycloak. Ohne `[[access.portal.oidc]]`-Einträge bleibt alles
beim E-Mail-Link.

**Unterstützt werden nur Anbieter mit OIDC-Discovery** (sie veröffentlichen unter
`<issuer>/.well-known/openid-configuration` ihre Endpunkte und Schlüssel). **GitHub wird nicht
unterstützt:** GitHub bietet für Benutzeranmeldungen kein OIDC, nur OAuth2, und liefert eine
verifizierte E-Mail-Adresse nur über einen zusätzlichen API-Aufruf.

**Kanonisierung der E-Mail-Adressen:** Konten und Sperren hängen an einem Hash der kanonisierten
Adresse. Die Einstellungen `dot_insensitive_domains` und `plus_insensitive` (Abschnitt `[access.portal]`)
bestimmen, wie Adressen kanonisiert werden. Sie müssen vor der ersten Registrierung festgelegt sein. Der Master
speichert beim ersten Portal-Start Version, Fingerabdruck und diese wirksamen Einstellungen. Findet ein späterer
Start eine andere Implementierung oder andere Einstellungen, startet das Portal nicht (Audit
`access.portal_refused`); der übrige Master läuft weiter. Wurden die Einstellungen geändert, setzt man sie auf
die im Log genannten gespeicherten Werte zurück. Hat sich die Implementierung geändert, ist eine Migration nötig,
die Konten und Sperren auf die neuen Regeln umstellt.

**Netzwerkziele:** Der Master prüft jede Adresse, zu der er sich verbindet (Discovery, Schlüssel, Token):

- Öffentliche Adressen sind erlaubt.
- Private und andere nicht öffentliche Adressen (etwa 10.x, 172.16.x bis 172.31.x, 192.168.x, IPv6 fc00::/7) sind nur für den Host von `issuer_url` erlaubt. So funktioniert ein Anbieter im internen Netz, wenn seine Endpunkte auf diesem Host liegen. Endpunkte auf anderen Hosts mit privaten Adressen werden abgelehnt.
- Loopback (127.0.0.0/8, ::1) und Link-Local-Adressen (169.254.0.0/16, fe80::/10, etwa Cloud-Metadaten wie 169.254.169.254) sind immer gesperrt.

### 11a.1 Konfiguration

```toml
[access.portal]
enabled = true
public_url = "https://portal.example.org"   # https, ohne Pfad; Basis der Redirect-URI
# ... übrige [access.portal]-Einstellungen wie oben ...

[[access.portal.oidc]]
name = "google"                              # Slug [a-z0-9-], eindeutig; Knopf auf der Anmeldeseite
issuer_url = "https://accounts.google.com"   # nur https
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/etc/swarmblock/oidc-google-secret"
scopes = ["openid", "email"]                 # Standard; "openid" ist Pflicht
allowed_email_domains = ["gmail.com"]        # Pflicht: erlaubte E-Mail-Domains dieses Anbieters

[[access.portal.oidc]]
name = "keycloak"
issuer_url = "https://sso.example.org/realms/main"
client_id = "swarmblock"
client_secret_file = "/etc/swarmblock/oidc-keycloak-secret"
allowed_email_domains = ["example.org"]
```

- `name` erscheint als Beschriftung des Anmeldeknopfs und im Pfad
  (`/oidc/<name>/start`). Namen müssen eindeutig sein.
- `allowed_email_domains` ist **Pflichtfeld** (keine Voreinstellung; fehlt es oder ist die Liste leer,
  startet der Dienst nicht). Es nennt die E-Mail-Domains, deren Adressen dieser Anbieter ausstellt.
  Jeder Eintrag ist genau eine Domain, ohne Subdomains: `example.org` erlaubt nicht
  `mail.example.org`. Die Domains werden wie die Adressen normalisiert (IDNA, Kleinschreibung);
  doppelte Einträge und ungültige Domains weist die Konfiguration ab. Adressen anderer Domains
  werden abgelehnt (Audit-Grund `domain_not_allowed`).
- `allowed_email_domains = ["*"]` erlaubt **alle** Domains. Der Eintrag `"*"` muss dann allein stehen.
  Verwenden Sie ihn nur bei Anbietern, die Adressen wirklich prüfen, etwa Google für `gmail.com`.
  Bei einem selbst betriebenen Keycloak oder GitLab mit offener Registrierung, oder bei einer
  weiterverkauften Domain kann ein Angreifer dort die Adresse `opfer@example.org` anlegen, die der
  Anbieter als verifiziert meldet. Damit meldet er sich im Konto des Opfers an, oder er bindet sich
  an die Adresse, bevor das Opfer sich registriert. Setzen Sie die Liste daher für jeden Anbieter einzeln.
- `use_proxy` (Standard `false`) legt fest, ob der OIDC-Client die Umgebungsvariablen
  `HTTP(S)_PROXY` nutzt. Standardmäßig verbindet er sich direkt, und der Schutz gegen interne Ziele
  (SSRF) prüft jede Zieladresse. Mit `use_proxy = true` löst der Proxy die Adressen auf, und der
  Schutz liegt beim Proxy. Der Master protokolliert dann beim Start eine Warnung. Der Schalter gilt
  je Anbieter, weil jeder Anbieter seinen eigenen HTTP-Client hat.
- Das Client-Secret steht **nie** in der Konfiguration, sondern in der Datei `client_secret_file`:
  eine Zeile, reguläre Datei (keine Symlinks, keine Sonderdateien), höchstens 4 KiB. Die Datei muss
  Modus `0600` haben (nur der Eigentümer hat Zugriff); andere Rechte weist der Dienst beim Start ab.
  Das Secret landet nicht in Logs oder im Audit.
- Der Dienst liest die Discovery-Daten beim Start und danach stündlich neu. Schlägt eine Auffrischung
  fehl, bleibt der zuletzt gültige Stand in Gebrauch. Solange ein Anbieter nie erfolgreich geladen
  wurde, ist sein Knopf nicht nutzbar (Meldung „nicht verfügbar“); das Portal selbst läuft weiter.

### 11a.2 Redirect-URI beim Anbieter eintragen

Die Redirect-URI ist fest und ergibt sich aus `public_url` und dem Namen des Anbieters:

```
<public_url>/oidc/<name>/callback
# Beispiel: https://portal.example.org/oidc/google/callback
```

Tragen Sie genau diese URI als „Authorized redirect URI“ (bzw. „Valid redirect URI“) bei dem
Anbieter ein, mit demselben Schema, Host und Pfad. Der Login nutzt Authorization Code mit PKCE; ein
Client-Secret ist dafür beim Anbieter als „Web-Anwendung“ anzulegen.

### 11a.3 Was akzeptiert wird

- **Nur verifizierte E-Mail-Adressen.** Der Anbieter muss `email` und `email_verified = true` im
  ID-Token liefern. Ohne bestätigte Adresse gibt es keine Anmeldung (Audit-Grund
  `email_unverified`). Prüfen Sie das für jeden Anbieter vor dem Einrichten.
- **Microsoft Entra ID (eigener Firmen-Tenant).** Entra liefert `email_verified` in der Regel nicht.
  Damit Anmeldungen über Entra funktionieren, setzen Sie für diesen Anbieter
  `trust_unverified_email = true` und tragen in `allowed_email_domains` nur die eigenen Domains des
  Tenants ein, etwa `["example.org"]`. Das Portal akzeptiert dann Adressen ohne `email_verified`, aber
  nur auf diesen Domains; andere Domains werden wie gewohnt abgelehnt (`domain_not_allowed`).
  ```toml
  [[access.portal.oidc]]
  name = "entra"
  issuer_url = "https://login.microsoftonline.com/<tenant-id>/v2.0"
  client_id = "<application-id>"
  client_secret_file = "/etc/swarmblock/oidc-entra-secret"
  allowed_email_domains = ["example.org"]
  trust_unverified_email = true
  ```
  **Warnung:** Mit diesem Schalter vertrauen Sie dem Anbieter, dass er die Adressen dieser Domains
  prüft. Ein Konto auf diesen Domains kann dann auch ohne bestätigte Adresse angelegt werden. Setzen
  Sie den Schalter nur für Tenants ein, die Ihrer Organisation gehören, und nie zusammen mit `"*"`
  (die Konfiguration weist das ab). Die Anmeldung wird im Audit-Eintrag `access.portal_login` mit
  `email_trust = "provider_policy"` vermerkt.
- **Wegwerf-Adressen** (Liste `disposable_domains_file`) werden auch beim OIDC-Login abgelehnt.
- **Gesperrte Identitäten** werden abgewiesen, egal über welchen Weg: sowohl die E-Mail-Adresse als
  auch das Anbieter-Konto (Aussteller und Subject) können gesperrt sein.
- **Wartezeit nach Selbstlöschung** gilt auch für OIDC-Anmeldungen.
- **Erste OIDC-Bindung wird per Mail gemeldet.** Wird ein Anbieter-Konto erstmals an ein bestehendes
  Konto gebunden (siehe 11a.4), schickt das Portal eine Benachrichtigung an die Kontaktadresse des
  Kontos. Sie nennt den Anbieter und bittet bei Unbekanntem, den Betreiber zu informieren. Die Mail
  enthält weder das Subject noch einen Token. Hat das Konto keine Kontaktadresse, unterbleibt sie
  stillschweigend. Ein Fehler beim Versand bricht den Login nicht ab.
- **Tokens nur asymmetrisch signiert** (RS256, PS256, ES256, EdDSA u. a.). `alg: none` und HMAC-Tokens
  werden zurückgewiesen.

### 11a.4 Ein Konto, zwei Anmeldewege

Ein Konto gehört zu einer E-Mail-Adresse, unabhängig davon, wie man sich anmeldet:

- Wer sich per E-Mail-Link registriert hat und sich danach per OIDC mit **derselben verifizierten
  Adresse** anmeldet, landet im **selben Konto**. Beim ersten OIDC-Login wird das Anbieter-Konto
  an dieses Konto gebunden.
- Ein neuer Nutzer mit OIDC legt damit ein Konto an, wenn die Adresse noch unbekannt ist.
- Ein Anbieter-Konto (Aussteller und Subject) gehört genau zu **einer** Adresse. Meldet sich
  dasselbe Anbieter-Konto mit einer **anderen** Adresse an, wird das abgelehnt („an eine andere
  Adresse gebunden; wenden Sie sich an den Betreiber“). Es entsteht kein zweites Konto. Dasselbe
  gilt, wenn ein Konto bereits an ein anderes Anbieter-Konto gebunden ist.
- Die Bindung wird nie im Klartext gespeichert, sondern als keyed Hash (BLAKE3 mit eigenem
  Schlüsselkontext). Ein Audit-Eintrag mit Anbieter und Grund, aber ohne Adresse, hält jede
  abgelehnte Anmeldung fest.

### 11a.5 Betrieb prüfen

- In der Anmeldeseite erscheint pro konfiguriertem Anbieter ein Link; ohne Einträge gibt es keinen.
- `curl`-Test der Discovery: `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- Schlägt der Login fehl, zeigt die Seite bewusst nur „fehlgeschlagen“. Den Grund nennt der
  Audit-Eintrag `access.oidc_rejected` (Feld `reason`, z. B. `email_unverified`, `disposable`,
  `subject_bound_elsewhere`, `domain_not_allowed`, `state_unknown`, `token_exchange`).

### 11a.6 Sperre aufheben

Eine Sperre hebt ein Admin mit `swarmblockctl access unban --identity-file <Datei|->` auf; die Adresse kommt aus einer Datei oder von stdin, nie als Argument. Der Befehl entfernt den Sperreintrag samt allen OIDC-Konten, die daran hängen, und schreibt die Aufhebung ohne die Adresse in das Audit (`access.ban_removed`). Danach kann sich die Adresse wieder registrieren, sofern keine Wartezeit nach einer Selbstlöschung noch läuft.

## 12. Troubleshooting

| Symptom | Ursache / Lösung |
|---|---|
| Master startet nicht: Passphrase | `passphrase_file` fehlt, falsche Rechte (muss 0600, Eigentümer root/Master-Benutzer, kein Symlink), < 16 Zeichen, oder bei systemd der Pfad ≠ `/run/credentials/swarmblock-master.service/keystore_passphrase` |
| Master: `NotInitialized` | `init` fehlt; `data_dir`/`master_id` passen nicht zur initialisierten Datenbank (Fehler „master_id in configuration differs …“) |
| `init` bricht ab, Marker `.init-incomplete` | `init --force-cleanup` |
| Startfehler Admin-/Metrik-Listener | Nicht-Loopback-Adresse nicht in `admin_allowed_networks` (Metriken zusätzlich `metrics_token_file` nötig) |
| ctl: Zertifikatsfehler | falsche/alte CA (`ca-export` erneut), URL-Host nicht in `server_names`, Uhrzeit |
| ctl: „token file … must not be accessible by group or others“ | `chmod 600` der Token-Datei |
| Panel: Login/Schreiben liefert 403 | `admin_allowed_origins` passt nicht exakt zur Origin; bei Proxy `admin_trusted_proxies`/`admin_allowed_sources` prüfen |
| Panel: Cookie wird nicht gesetzt | Kein HTTPS bzw. CA nicht vertraut (`__Host-`-Cookie benötigt Secure) |
| Enrollment schlägt fehl | Token abgelaufen/schon benutzt (neu erzeugen); Endpunkt `enroll_public_endpoint` von außen nicht erreichbar; Rate-Limit (`enroll_per_minute`); Fingerprint-Abweichung (falscher Master/MITM). Nach außen nur generische Fehler; Details im Master-Log |
| Client: „missing pinned … run `swarmblock-client enroll` first“ | `enroll` nicht (erfolgreich) ausgeführt oder anderes `state_dir` |
| Client bleibt `pending` | `swarmblockctl client approve --zone … <id>` |
| Daemon: „cannot read scenario package“ | `scenario_package` fehlt/ungültig (siehe 8.5) |
| Enforcer lehnt Konfiguration/Schlüssel ab | Eigentümer/Rechte: `enforcer.toml` und `master.pub` root-eigen, nicht gruppen-/weltbeschreibbar, keine Symlinks, nicht im Besitz von `ipc.peer_uid`; `enroll` als root |
| Enforcer: `master_endpoints must list at least one master address` | Die IP-Adresse(n) des Masters eintragen; der Enforcer nimmt nur IP-Adressen an. Den Hostnamen des Masters aus `client.toml` schützt der Client-Daemon automatisch |
| nft-Set bleibt leer | Dry-Run aktiv (lokal, Client, Zone oder Master) oder noch kein Control-Frame (fail-safe); Enforcer-Log/Status prüfen |
| Daemon kann Enforcer-Socket nicht erreichen | Socket 0660 in Gruppe `swarmblock`, `ipc.peer_uid` falsch, Enforcer läuft nicht |
| Bouncer startet nicht: Versionsdatei fehlt/defekt | `run --reset-rollback-state` (bewusst) |
| AWS-Ziel bricht ab: fremde Einträge | `take_ownership = true` nach Prüfung |
| Peer verbindet nicht | beide Seiten importiert? `peer_listen`/Port erreichbar; `public_endpoint`/`tls_server_name` stimmen; Peer `enabled`; Zeit synchron (Hüllen haben Gültigkeitsfenster); nur die Seite mit der kleineren `master_id` baut auf |
| Peer-Decisions werden nicht übernommen | `receive_mode`, `accept_policy` (Szenarien, `target_zones`), `min_trust_level`, Quorum `k_peer`/`t_peer`, Quellen-Limits; Metriken `swarmblock_peer_decisions_received_total{result}` |
| Logs | Master/Client/Bouncer loggen auf stderr (journald); Master optional `--log-json`; Level über `RUST_LOG` (Master: `EnvFilter`, Standard `info`) |
