[English](README.md) | Deutsch

# Paketierung

- `docker-compose.yml`: Master (Passphrase des Keystores über ein Docker-Secret, `passphrase_file`); Admin-API nur auf Loopback. Web-Panel in zwei Varianten:
  - A (empfohlen): Der Master liefert das Panel selbst aus. Image `swarmblock-master:panel` (Target `master-panel`, Panel unter `/usr/share/swarmblock/panel`), `MASTER_IMAGE=swarmblock-master:panel docker compose up`. In `master.toml`: `admin_panel_dir = "/usr/share/swarmblock/panel"`, `admin_listen = "0.0.0.0:8443"` mit passendem `admin_allowed_networks` (Docker-Netz; im Container ist der Peer nicht Loopback), und `admin_allowed_origins = ["https://<Host>:8443"]` (der Ursprung des Panels ist die Admin-API selbst; ohne passenden Eintrag werden Schreibzugriffe abgelehnt). Panel-Benutzer: `docker compose run --rm master user create ... --config /etc/swarmblock/master.toml`.
  - B: statisches nginx-Panel als Dienst `panel` (Profil `nginx-panel`, Port 8080 nur auf Loopback); davor einen TLS-Reverse-Proxy setzen und dessen Ursprung in `admin_allowed_origins` eintragen.
- `systemd/swarmblock-master.service`: gehärtete Unit (DynamicUser, `StateDirectory`, `ProtectSystem=strict`, leere Capability-Bounding-Menge, `SystemCallFilter=@system-service`). Die Passphrase kommt über `LoadCredential`. **Wichtig:** Die Konfiguration löst `$CREDENTIALS_DIRECTORY` bzw. `${CREDENTIALS_DIRECTORY}` nicht auf; deshalb muss `master.toml` den festen Pfad enthalten: `[keystore] passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"`. Er muss zum Unit-Namen passen (bei einer Umbenennung der Unit anpassen).
- Units für Client und Bouncer: `crates/swarmblock-client/packaging/systemd/`, `crates/swarmblock-bouncer/packaging/systemd/`.
- Images: `docker/` (Build-Kontext: Wurzel des Workspace), lokal gebaut mit `make images`; Entwicklungs-Image mit `make dev-image`.
- `sysusers.d/swarmblock.conf`, `tmpfiles.d/swarmblock.conf`: Benutzer und Verzeichnisse für Client, Enforcer und Bouncer (der Master nutzt `DynamicUser`). Installation:
  ```sh
  sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
  sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
  sudo systemd-sysusers swarmblock.conf && sudo systemd-tmpfiles --create swarmblock.conf
  ```
  Benutzer: `swarmblock` (Daemon, Gruppe `swarmblock`), `swarmblock-enforcer` (Mitglied der Gruppe `swarmblock`, Socket 0660 im Verzeichnis `/run/swarmblock` 0750), `swarmblock-bouncer`, `swarmblock-docker` (Docker-Reader, `swarmblock-docker-reader.service`; die Unit bekommt die Gruppe `docker` zur Laufzeit über `SupplementaryGroups=docker`, nur solange der Reader läuft; eine dauerhafte Mitgliedschaft gibt es nicht, und das Paket legt keine an). Docker muss vor dem Start des Readers installiert sein (die Gruppe `docker` existiert). tmpfiles legt `/etc/swarmblock` (root 0755), `master.pub` (root:root 0644), `/var/lib/swarmblock` und `/var/lib/swarmblock/keys` (Dienstbenutzer 0700), `/var/lib/swarmblock-enforcer` (Enforcer-Benutzer 0700; wird in der Unit `User=root` gesetzt, auf root:root ändern) und `/var/lib/swarmblock-bouncer` an. `swarmblock-client enroll`, als root ausgeführt, übergibt `state_dir` dann an `service_user` aus `client.toml` (Standard `swarmblock`, mit `--owner <user>` änderbar; Schlüssel 0600, Verzeichnisse 0700); `master.pub` bleibt root-eigen, sonst weist der Enforcer es ab. Ohne root warnt `enroll`, dass beides nicht stimmt.

## Client-Pakete (`.deb` und `.rpm`)

Der Client-Daemon (`swarmblock-client`, Crate `crates/swarmblock-client`) wird für x86_64 und aarch64 als `swarmblock-client` in beiden Formaten paketiert. Das Paket installiert:

- `/usr/bin/swarmblock-client`,
- die Units `swarmblockd.service`, `swarmblock-enforcer.service`, `swarmblock-docker-reader.service` nach `/usr/lib/systemd/system/`,
- `/usr/lib/sysusers.d/swarmblock.conf` und `/usr/lib/tmpfiles.d/swarmblock.conf` (aus diesem Ordner),
- Beispielkonfigurationen und die Lizenzdateien unter `/usr/share/doc/swarmblock-client/`.

Es installiert **keine** live verwendeten `/etc/swarmblock/client.toml` oder `enforcer.toml`. Das Installationsskript legt die Benutzer (`systemd-sysusers`) und Verzeichnisse (`systemd-tmpfiles`) an und führt `daemon-reload` aus. Es aktiviert oder startet keinen Dienst. Bei Upgrades werden nur Dienste neu gestartet, die schon laufen (`try-restart`). Beim Entfernen werden die Dienste gestoppt und deaktiviert; `/etc/swarmblock`, die Zustandsverzeichnisse `/var/lib/swarmblock*` und die Benutzer bleiben erhalten, weil sie die Schlüssel des Clients enthalten.

Abhängigkeiten (ausdrücklich in `crates/swarmblock-client/Cargo.toml` festgelegt, nicht automatisch erkannt, damit sie nicht vom Build-Host abhängen): `libc6 (>= 2.28)` im `.deb`, `glibc >= 2.28` im `.rpm`, und `systemd` (für `systemd-sysusers`, `systemd-tmpfiles`, `systemctl`) in beiden. Das Binary braucht nur `libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2` und den dynamischen Lader, alles von glibc bereitgestellt. `nftables` ist ein empfohlenes Paket (Standard-Backend des Enforcers). Die Backends iptables/ipset und ufw brauchen weitere Werkzeuge und sind nicht deklariert; siehe `docs/de/SETUP.md`, Abschnitt 8.4.

### Dateien in diesem Ordner

- `install-tools.sh`: installiert die festgelegten Werkzeuge (zig 0.15.2 mit Prüfsumme, cargo-zigbuild 0.25.1, cargo-deb 3.8.0, cargo-generate-rpm 0.21.1) und die Systempakete (protoc, cmake, clang, rpm, rpm2cpio, cpio, binutils). Installiert nur in `SWB_TOOLS_DIR`. `--system-only` installiert nur die Systempakete.
- `build.sh <x86_64|aarch64> [output-dir]`: baut das Binary mit `cargo zigbuild --release --locked --target <triple>.2.28` (dieselbe glibc-Untergrenze und Flags wie `.github/workflows/release.yml`), danach `.deb` und `.rpm`. Standardausgabe: `dist/client-packages/` (von Git ignoriert). Ist `RELEASE_TAG` gesetzt, muss es `v<Crate-Version>` sein.
- `test-packages.sh <dist-dir> <arch>`: statische Prüfungen: Control- und Header-Metadaten, exakte Dateiliste, nichts unterhalb von `/etc`, ELF-Maschinentyp, höchste GLIBC-Symbolversion (muss <= 2.28 sein) und dasselbe Binary (MD5) in `.deb` und `.rpm`.
- `test-install.sh <dist-dir> <arch>`: Installationstests nur mit der Docker-CLI: `.deb` in `debian:12-slim`, `.rpm` in `rockylinux:9`, jeweils mit und ohne Gruppe `docker`. Installation, Benutzer, Verzeichnisse, `--version`, Neuinstallation, Entfernen. Konfigurations- und Zustandsmarker müssen das Entfernen überstehen. Nur Pakete der Host-Architektur laufen (aarch64 auf einem aarch64-Host; x86_64 wird dort übersprungen).
- `publish.sh <dist-dir>`: lädt die Pakete hoch und hängt sie mit `SHA256SUMS` an das Release (siehe unten). Braucht die CI-Variablen und `FORGEJO_TOKEN`.
- `scripts/postinst`, `scripts/prerm`, `scripts/postrm`: Maintainer-Skripte. Sie dienen als Debian-Maintainer-Skripte und als RPM-Scriptlets (beide Aufrufkonventionen werden behandelt).
- `tests/deb-install.sh`, `tests/rpm-install.sh`: laufen in den Testcontainern.

### Lokal bauen und testen (in Containern)

Auf dem Host wird nichts installiert. Der Build läuft im Image `swarmblock-dev`, demselben wie bei den anderen Zielen, mit den Werkzeugen im Volume `swarmblock-tools` und der Build-Ausgabe im Volume `swarmblock-target`:

```sh
make dev-image                  # einmalig
make client-packages            # baut x86_64- und aarch64-.deb/.rpm nach dist/client-packages/
make client-packages-test       # statische Prüfungen für beide Architekturen
make client-packages-install-test   # Installationstests in Containern (aarch64 auf einem aarch64-Host)
```

`make client-packages-*` führt pro Containerlauf eine Architektur aus. Das Ausgabeverzeichnis `dist/client-packages/` wird von Git ignoriert. Auf einem Docker-Volume mit wenig freiem Platz die Build-Ausgabe unter `/target/pkg` nach dem Lauf mit der Docker-CLI löschen (das Makefile tut das nicht).

### Woodpecker-Pipeline

Datei: `.woodpecker/client-packages.yml` (Woodpecker-3.x-Syntax). Die Schritte rufen nur die oben genannten Skripte auf:

| Schritt | Läuft auf | Zweck |
|---|---|---|
| `build-x86_64` | `rust:1.100.1-trixie` | Werkzeuge installieren, x86_64-Binary und Pakete bauen |
| `build-aarch64` | gleich | aarch64-Binary und Pakete (mit zig gecrosskompiliert) |
| `test-packages` | gleich | statische Prüfungen für beide Architekturen |
| `publish` | `alpine:3.22` | `publish.sh`; nur für `event: tag` mit `ref: refs/tags/v*` |

Auslöser: Ein Push auf den Branch `dev` baut und testet nur. Ein Tag `v*` baut, testet und veröffentlicht. Pull Requests starten die Pipeline nie (kein `pull_request`-Ereignis in der `when`-Bedingung des Workflows).

Die Pipeline nutzt die eingebauten Woodpecker-Variablen `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME` und `CI_COMMIT_TAG`. Kein Server, kein Besitzer und kein Repository ist fest eingetragen. Das Rust-Image ist auf die Version des Dev-Images festgelegt; zig und die cargo-Werkzeuge sind in `install-tools.sh` festgelegt.

`publish.sh` arbeitet in zwei Phasen.

Phase 1 prüft und lädt nichts hoch:

1. Jedes `.deb` und `.rpm` wird in seiner Registry gesucht: `GET /api/packages/<owner>/debian/pool/stable/main/<file>` und `GET /api/packages/<owner>/rpm/package/swarmblock-client/<version>-1/<arch>` (Routen aus dem Forgejo-Quellcode, nicht aus der Benutzerdokumentation). Fehlende Dateien werden zum Hochladen vorgemerkt; vorhandene werden heruntergeladen und ihr SHA-256 mit dem lokalen verglichen.
2. Das Release zum Tag wird gesucht (`GET /api/v1/repos/<owner>/<repo>/releases/tags/<tag>`). Seine Assets werden ebenso verglichen; jedes Asset wird von seiner `browser_download_url` geladen, und nur wenn diese URL mit `CI_FORGE_URL` beginnt.

Weicht eine vorhandene Datei vom lokalen Build ab, bricht das Skript ab, nennt die Datei und lädt nichts hoch. Builds sind nicht bitgleich, deshalb darf ein erneuter Lauf nach einem Teilfehler keine neuen Bytes neben alten anhängen.

Phase 2 lädt hoch und hängt an, was fehlt:

3. Die `.deb`-Dateien nach `PUT /api/packages/<owner>/debian/pool/stable/main/upload`.
4. Die `.rpm`-Dateien nach `PUT /api/packages/<owner>/rpm/upload` (keine RPM-Gruppe).
5. Das Release, falls es noch nicht existiert (`POST /api/v1/repos/<owner>/<repo>/releases`).
6. Die vier Pakete und `SHA256SUMS` als Release-Assets (`POST .../releases/<id>/assets?name=...`).

Erneute Läufe mit gleichen Dateien überspringen alles („identical SHA-256“) und erzeugen keine Duplikate. Eine fehlgeschlagene Anfrage (4xx oder 5xx) bricht das Skript mit dem HTTP-Status ab. Ein 409 beim Hochladen bedeutet, dass während des Laufs eine Datei erschienen ist und nicht verglichen wurde; das Skript bricht ab und sagt das.

Sicherheit: `CI_FORGE_URL` muss `https://` sein. `http://` ist nur für `127.0.0.1` und `localhost` erlaubt (für den Mock-Test). curl folgt nie Weiterleitungen, damit das Token nie an ein Weiterleitungsziel gesendet wird.
Der Tag muss `v<MAJOR>.<MINOR>.<PATCH>` sein (nur Ziffern und Punkte; Pre-Releases werden abgelehnt), und das Token darf keine Steuerzeichen enthalten; beides wird vor jeder Anfrage geprüft.

Nicht gegen einen echten Forgejo-17-Server geprüft: die Download-Route der `.rpm`-Versionszeichenkette (`<version>-1`) und ob ein vorhandenes Paket über diese Routen gefunden wird. Liefert die RPM-Suche für ein vorhandenes Paket 404, endet das Hochladen mit 409, und das Skript bricht ab; die Meldung sagt das.

### Geheimnis und Berechtigungen

Dieses Geheimnis in Woodpecker für das Repository anlegen und die Ereignisse `tag` und `push` dafür erlauben (das Ereignis `push` braucht der Image-Push nach `dev`, siehe „Container-Images“ unten):

- Name: `forgejo_token`. Wird im Schritt `publish` als `FORGEJO_TOKEN` genutzt, als Header `Authorization: token`, aus einer curl-Konfiguration auf stdin gelesen. Es wird nie ausgegeben und nie auf einer Kommandozeile übergeben. Die Push-Schritte der Images nutzen es als Registry-Passwort.
- Forgejo: ein persönliches Zugriffstoken eines Benutzers mit Schreibrecht auf das Repository. Nötige Rechte: `write:package` (Container- und Paket-Registries) und Repository-Schreibzugriff (Releases). Ein eigenes Konto oder ein widerrufbares Token verwenden und das persönliche Login-Token nicht wiederverwenden.

Der Schritt `publish` führt `publish.sh` aus dem getaggten Commit aus. Wer einen Tag `v*` pushen darf, kann
deshalb beliebige Skripte aus dem Repository in diesem Schritt ausführen lassen und das Token nutzen. Deshalb:

- Forgejo: das Tag-Muster `v*` schützen (Repository-Einstellungen, geschützte Tags), damit nur vertrauenswürdige
  Benutzer solche Tags anlegen oder ändern können.
- Woodpecker: das Geheimnis `forgejo_token` auf die Ereignisse `tag` und `push` beschränken und, wenn die
  Woodpecker-Version es unterstützt, nur für die Images `alpine:3.22` (Schritt publish) und
  `woodpeckerci/plugin-docker-buildx` (Push-Schritte der Images) freigeben.
- Ein Token eines eigenen Benutzers verwenden, der nur Paket-Schreibzugriff und Repository-Schreibzugriff hat,
  ohne weitere oder Admin-Rechte; das Token erneuern, wenn Personen das Team verlassen.

Woodpecker-Einstellungen: x86_64-Runner mit Docker-Backend (der Build kreuzkompiliert aarch64 mit zig). Die Client-Paket-Pipeline braucht weder den privilegierten Modus noch den Docker-Socket: die Container-Installationstests (`test-install.sh`) laufen nicht in der CI und werden lokal mit `make client-packages-install-test` ausgeführt. (Die Image-Pipeline braucht den privilegierten Modus, siehe „Container-Images“.)

### Container-Images (Woodpecker)

Datei: `.woodpecker/docker-images.yml`. Sie baut die vier Images aus `docker/` (Build-Kontext: Wurzel des Workspace) und lädt sie in die Forgejo-Container-Registry `git.ar21.de/sebleh/` hoch:

| Image | Dockerfile, Target | Tags bei Push auf `dev` | Tags bei Tag `v<Version>` |
|---|---|---|---|
| `swarmblock-master` | `docker/master.Dockerfile`, `master` | `dev` | `<Version>`, `latest` |
| `swarmblock-master` | `docker/master.Dockerfile`, `master-panel` | `dev-panel` | `<Version>-panel`, `panel` |
| `swarmblock-panel` | `docker/master.Dockerfile`, `panel` (nginx) | `dev` | `<Version>`, `latest` |
| `swarmblock-bouncer` | `docker/bouncer.Dockerfile` | `dev` | `<Version>`, `latest` |

`<Version>` ist der Tag ohne das `v`. Der Tag muss `v<MAJOR>.<MINOR>.<PATCH>` sein (kein Pre-Release, wie bei den Client-Paketen). Der Schritt `prepare-tags` prüft ihn vor allem anderen; die Push-Schritte lesen die geprüften Tags aus Dateien (Plugin-Einstellung `tags_file`), der Tag landet also nie in einer Einstellung.

Auslöser:

- Ein Tag `v*` lädt die Release-Tags hoch (und die `-panel`-Varianten des Masters).
- Ein Push auf den Branch `dev` lädt die `dev`-Tags hoch.
- Pushes auf andere Branches bauen nur (`dry_run`). Pull Requests starten diese Pipeline nie (kein `pull_request`-Ereignis in der `when`-Bedingung des Workflows), damit kein privilegierter Schritt für fremden Code läuft. Diese Schritte haben keine Registry-Anmeldung und kein Geheimnis.

Plattform: `linux/amd64` (die Woodpecker-Runner sind x86_64). Sie steht einmal im Block `variables` der Datei, damit arm64 später ergänzt werden kann.

Builder: das offizielle Plugin `woodpeckerci/plugin-docker-buildx`, auf Version 6.1.2 und den Digest seines Multi-Arch-Index festgelegt (aus der Registry-API gelesen).

Was der Betreiber einstellen muss:

- Das Geheimnis `forgejo_token` muss auch für das Ereignis `push` erlaubt sein, weil Dev-Pushes es brauchen (siehe „Geheimnis und Berechtigungen“ oben).
- Das Token braucht `write:package`.
- In Forgejo den Branch `dev` und die Tags `v*` schützen. Wer dorthin pushen darf, kann Images unter dem Konto des Besitzers veröffentlichen.
- Das Plugin läuft im privilegierten Modus (es startet `dockerd`). Woodpecker erlaubt den privilegierten Modus nur für vertrauenswürdige Repositories; das Repository muss daher in den Woodpecker-Projekteinstellungen als vertrauenswürdig markiert sein. Auch Build-only-Läufe laufen privilegiert; deshalb sollten nur vertrauenswürdige Benutzer Branches pushen dürfen. Hat der Admin die Liste der privilegierten Plugins (`WOODPECKER_PLUGINS_PRIVILEGED`) geändert, `woodpeckerci/plugin-docker-buildx:6.1.2` eintragen; der Eintrag muss die Image-Referenz einschließlich Tag treffen. Die Woodpecker-Dokumentation nennt für diese Einstellung keinen Standardwert; hier ließ sich deshalb nicht prüfen, ob das Plugin auf einer Standardliste steht.

### Hinweise und Grenzen

- Die Gruppe `docker` steht nicht in `sysusers.d`, und eine Mitgliedschaft von `swarmblock-docker` darin wird nicht dauerhaft angelegt. Der RPM-Builder macht jede `m`-Zeile zu einer harten `Requires` auf die Gruppe, was Installationen auf Hosts ohne Docker blockieren würde. Der Docker-Socket ist root-äquivalent, deshalb bekommt ihn nur der laufende Reader, über `SupplementaryGroups=docker` in seiner Unit. Docker muss vor dem Start des Readers installiert sein; fehlt die Gruppe, bricht systemd den Start der Unit ab (Status 216/GROUP). Das Post-Install-Skript legt keine Mitgliedschaft an und warnt auch nicht bei einer fehlenden Gruppe. Die Benutzer und Verzeichnisse werden in jedem Fall angelegt.
- Die `.rpm`-Dateien sind nicht signiert (kein Schritt `rpmsign`). Die von Forgejo erzeugte Repo-Datei (`/api/packages/<owner>/rpm.repo`) setzt `gpgcheck=1`, wodurch dnf diese Pakete ablehnt. Die Schritte zu dnf in `docs/de/SETUP.md`, Abschnitt 8.0, setzen deshalb `gpgcheck=0` und `repo_gpgcheck=1` (signierte Repo-Metadaten, die die Prüfsumme jedes Pakets enthalten) und nutzen dieselben `baseurl` und `gpgkey` wie die erzeugte Datei. Auf einem echten Forgejo-17-Server geprüft: die Repo-Datei, ihre `baseurl` und `gpgkey` sowie die Schlüssel-URL. Nicht getestet: die Prüfung der Metadaten-Signatur mit einem veröffentlichten Paket. Beide Prüfungen niemals gleichzeitig ausschalten.
- `build.sh` nutzt für die `.rpm` `--auto-req disabled`: Die Abhängigkeiten sind die ausdrücklichen aus `Cargo.toml`. Die automatische Erkennung hängt vom Build-Host ab (`ldd`, `find-requires`) und lieferte für eine andere Architektur falsche Ergebnisse.
- `sysusers.d/swarmblock.conf` enthält auch die Benutzer des Remote-Bouncers (`swarmblock-bouncer`) und des Docker-Readers. Ein späteres eigenes Bouncer-Paket würde dieselbe Datei mitliefern, was zu einem Konflikt führt. Die Datei erst dann aufteilen.
