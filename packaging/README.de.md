[English](README.md) | Deutsch

# Packaging

Die Version steht an einer Stelle: `packaging/VERSION` (MAJOR.MINOR.PATCH). Release-Tags sind `v<VERSION>`; Build,
Pakete und Veröffentlichung lehnen einen Tag ab, der nicht dazu passt. Jedes Programm gibt sie mit `version`,
`--version` oder `-version` aus; jeder Bau setzt sie mit `-ldflags "-X main.version=<VERSION>"`.

## Dateien

- `docker-compose.yml`: Master, der die Keystore-Passphrase als Docker-Secret bekommt (`passphrase_file`); die
  Admin-API nur auf dem Loopback. Web-Panel in zwei Varianten:
  - A (empfohlen): der Master liefert das Panel selbst. Image `swarmblock-master:panel` (Target `master-panel`,
    Panel unter `/usr/share/swarmblock/panel`), `MASTER_IMAGE=swarmblock-master:panel docker compose up`.
  - B: statisches nginx-Panel als Dienst `panel` (Profil `nginx-panel`, Port 8080 nur auf dem Loopback); davor einen
    TLS-Reverse-Proxy betreiben.
- `systemd/swarmblock-master.service`: gehärtete Unit (eigener Benutzer `swarmblock-master`, `StateDirectory`, `ProtectSystem=strict`, leere
  Capability-Bounding-Menge, `SystemCallFilter=@system-service`). Die Passphrase kommt über `LoadCredential`. Die
  Konfiguration expandiert `$CREDENTIALS_DIRECTORY` nicht, daher muss `master.toml` den festen Pfad
  `passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"` enthalten. Bei Umbenennung der
  Unit anpassen.
- `systemd/swarmblock-client.service`, `swarmblock-enforcer.service`, `swarmblock-docker-reader.service`: Units des
  Client-Pakets (siehe unten).
- `examples/client.toml`, `examples/enforcer.toml`: Vorlagen für die Konfiguration. Die Pakete liefern sie nur als Dokumentation aus.
- `sysusers.d/swarmblock.conf`, `tmpfiles.d/swarmblock.conf`: Benutzer und Verzeichnisse für Client, Enforcer und Bouncer
  (auch `swarmblock-master` für den Master). Installation:
  ```sh
  sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
  sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
  sudo systemd-sysusers swarmblock.conf && sudo systemd-tmpfiles --create swarmblock.conf
  ```
  Benutzer: `swarmblock` (Client-Daemon, Gruppe `swarmblock`), `swarmblock-enforcer` (Mitglied der Gruppe `swarmblock`,
  Socket 0660 in `/run/swarmblock` 0750), `swarmblock-bouncer`, `swarmblock-docker` (Docker-Leser,
  `swarmblock-docker-reader.service`). Der Leser bekommt die Gruppe `docker` zur Laufzeit über `SupplementaryGroups=docker`,
  nur solange er läuft; das Paket legt keine dauerhafte Mitgliedschaft an. Docker muss installiert sein (die Gruppe
  `docker` existiert), bevor der Leser startet. tmpfiles legt `/etc/swarmblock` (root 0755), `master.pub` (root:root 0644),
  `/var/lib/swarmblock` und `/var/lib/swarmblock/keys` (Dienstbenutzer 0700), `/var/lib/swarmblock-enforcer` (Enforcer 0700)
  und `/var/lib/swarmblock-bouncer` an. `swarmblock-client enroll` übergibt als root `state_dir` an `service_user` aus
  `client.toml` (Standard `swarmblock`, mit `--owner` änderbar); Schlüssel bleiben 0600, Verzeichnisse 0700.
  `master.pub` bleibt root-eigen, sonst lehnt der Enforcer die Datei ab.
- `check-migrations.sh`: Prüfung nach ADR-0020. Jede Migration des neuesten Release-Tags muss unverändert im Arbeitsbaum
  stehen; neue Dateien sind erlaubt. Ohne Release-Tag, der den Ordner `internal/store/migrations` enthält, besteht die
  Prüfung. Läuft über `make migrations`.
- `client/`: Client-Pakete (unten). `docker/` (im Wurzelverzeichnis des Repositorys): Container-Images.

## Client-Pakete (`.deb` und `.rpm`)

Das Client-Daemon (`swarmblock-client`, aus `cmd/swarmblock-client`) wird für x86_64 und aarch64 als `swarmblock-client`
in beiden Formaten paketiert. Das Binary ist statisch (`CGO_ENABLED=0`, Cross-Compile über `GOOS`/`GOARCH`); die Pakete
brauchen daher keine C-Bibliothek und haben keine glibc-Untergrenze. Das Paket installiert:

- `/usr/bin/swarmblock-client`,
- die Units `swarmblock-client.service`, `swarmblock-enforcer.service` und `swarmblock-docker-reader.service` in
  `/usr/lib/systemd/system/`,
- `/usr/lib/sysusers.d/swarmblock.conf` und `/usr/lib/tmpfiles.d/swarmblock.conf` (aus `client/sysusers.conf` und
  `client/tmpfiles.conf`: nur die Benutzer und Pfade des Clients, nicht die von Master oder Bouncer),
- Beispielkonfigurationen und Lizenzdateien in `/usr/share/doc/swarmblock-client/`.

Das Admin-Werkzeug `swarmblockctl` (aus `cmd/swarmblockctl`) hat eigene Pakete, `swarmblockctl` in beiden Formaten, für
dieselben Architekturen. Es ist ein statisches Binary ohne Abhängigkeiten. Daher installiert es sich allein auf einer
Admin-Arbeitsstation ohne Client und neben `swarmblock-client`. Es installiert nur `/usr/bin/swarmblockctl` und die
Lizenzdateien in `/usr/share/doc/swarmblockctl/`: kein Dienst, kein Benutzer, keine Konfiguration und kein
Maintainer-Skript. Seine Metadaten (Version, Release, Maintainer, Homepage, Lizenz) sind die des Clients. Die Pakete
gibt es ab `v0.2.1`.

Es installiert keine fertige `/etc/swarmblock/client.toml` oder `enforcer.toml`. Das Installationsskript legt die Benutzer
(`systemd-sysusers`) und Verzeichnisse (`systemd-tmpfiles`) an und führt `daemon-reload` aus. Es aktiviert und startet keinen
Dienst. Upgrades starten nur bereits laufende Dienste neu (`try-restart`). Die Entfernung stoppt und deaktiviert die Dienste
und behält `/etc/swarmblock`, die Zustandsverzeichnisse `/var/lib/swarmblock*` und die Benutzer, weil dort die Schlüssel liegen.

Abhängigkeiten, deklariert in `packaging/client/nfpm.yaml`: `systemd` (für `systemd-sysusers`, `systemd-tmpfiles`,
`systemctl`) in beiden Formaten; `nftables` wird in beiden Formaten empfohlen (der Standard-Backend des Enforcers). Die
Backends iptables/ipset und ufw brauchen weitere Werkzeuge und sind nicht deklariert; siehe [docs/de/CLIENT.md](../docs/de/CLIENT.md), Abschnitt „enforcer.toml“.

### Dateien in `client/`

- `build.sh <x86_64|aarch64|darwin> [Ausgabeverzeichnis]`: baut die statischen Binaries von `swarmblock-client` und `swarmblockctl`
  (`go build -trimpath -ldflags "-s -w -X main.version=<VERSION>"`) und danach von jedem `.deb` und `.rpm` mit nfpm, insgesamt
  vier Dateien. Mit `darwin` baut es nur `swarmblockctl` für macOS, als einfache statische Dateien ohne Paket:
  `swarmblockctl_<VERSION>_darwin_arm64` und `swarmblockctl_<VERSION>_darwin_amd64` (`CGO_ENABLED=0`; nicht signiert, nicht
  notarisiert).
  nfpm ist fest versioniert (`NFPM_VERSION` in `build.sh`) und läuft als
  `go run github.com/goreleaser/nfpm/v2/cmd/nfpm@<Version>`, daher gelangt es nicht in `go.mod`. Die Konfigurationen sind
  `client/nfpm.yaml` und `ctl/nfpm.yaml`. Die Platzhalter setzt das Skript, weil nfpm Umgebungsvariablen nicht expandiert.
  Standardausgabe: `dist/client-packages/` (von Git ignoriert). Ist `RELEASE_TAG` gesetzt, muss es `v<packaging/VERSION>` sein.
- `install-tools.sh`: installiert `rpm`, `rpm2cpio` und `cpio` für die statischen Prüfungen. Zum Bauen ist nichts weiter nötig.
- `test-packages.sh <Paketverzeichnis> <Architektur>`: statische Prüfungen beider Pakete: Metadaten von Control-Datei und
  RPM-Header, genaue Dateiliste, nichts unterhalb von `/etc` in den Paketen, das Binary ist statisch (kein Interpreter, keine
  `NEEDED`-Bibliothek), ELF-Maschinentyp, dasselbe Binary (MD5) in `.deb` und `.rpm` sowie dieselben Angaben zu Maintainer,
  Homepage, Version und Lizenz in beiden Paketen. Das RPM darf weder `group(docker)` noch eine C-Bibliothek als Abhängigkeit
  haben. `swarmblockctl` hat gar keine Abhängigkeiten. Mit `darwin` prüft es die beiden macOS-Binaries: 64-Bit-Mach-O für die
  richtige CPU, für darwin mit `CGO_ENABLED=0` gebaut und mit der Versionszeichenkette darin. Die Prüfung läuft unter Linux;
  kein macOS-Binary wird ausgeführt.
- `test-install.sh <Paketverzeichnis> <Architektur>`: Installationstests nur mit der Docker-CLI. `.deb` in `debian:12-slim`,
  `debian:13-slim`, `ubuntu:24.04` und `ubuntu:26.04`; `.rpm` in `rockylinux:9`. Pro System laufen drei Container gleichzeitig:
  Client und `swarmblockctl` zusammen mit Gruppe `docker`, dasselbe ohne sie und `swarmblockctl` allein. Geprüft werden Benutzer,
  Gruppen, Verzeichnisse und Modi, die Units, die Beispiele, das Fehlen einer fertigen Konfiguration, der Exit-Status der
  Nutzungsausgabe (2, ohne Argumente), `swarmblockctl --help` (Exit-Status 0), Neuinstallation und Entfernung. Konfigurations-
  und Zustandsmarker müssen die Entfernung überstehen. Kein Test braucht einen laufenden systemd. Nur Pakete der Host-Architektur
  laufen (aarch64 auf einem aarch64-Host; x86_64 wird dort übersprungen).
- `publish.sh <Paketverzeichnis>`: lädt die acht Pakete hoch und hängt sie zusammen mit den beiden macOS-Binaries und
  `SHA256SUMS` an das Release (siehe unten).
- `scripts/postinst`, `scripts/prerm`, `scripts/postrm`: Maintainer-Skripte. Sie dienen als Debian-Maintainer-Skripte und als
  RPM-Scriptlets (beide Aufrufkonventionen werden behandelt).
- `sysusers.conf`, `tmpfiles.conf`: die Benutzer, Gruppen und Verzeichnisse des Clients (unter den oben genannten Namen
  installiert).
- `tests/deb-install.sh`, `tests/rpm-install.sh`: laufen in den Testcontainern.
- `tests/publish-mock-test.sh`, `tests/mock_forgejo.py`: Test von `publish.sh` gegen einen lokalen Mock (kein echter Server).
- `tests/repo-test.sh`: der Repository-Test (unten). `tests/guest.sh` und `tests/repo-api.sh` sind seine Helfer; sie laufen
  in den Gästen und im Publish-Container.

### Lokal bauen und testen (in Containern)

Auf dem Host wird außer Docker nichts installiert. Das Makefile führt den Bau im Image `golang:1.27.5-trixie` aus (Tag in
der Makefile-Variable `GO_IMAGE`):

```sh
make client-packages                # .deb und .rpm von swarmblock-client und swarmblockctl, x86_64 und aarch64, dazu die macOS-Binaries von swarmblockctl, nach dist/client-packages/
make client-packages-test           # statische Prüfungen für beide Architekturen und die macOS-Binaries
make client-packages-install-test   # Installationstests in Containern (aarch64 auf einem aarch64-Host)
make client-publish-test            # publish.sh gegen den lokalen Mock
make client-packages-repo-test      # Repository-Test mit echter Forgejo und systemd-Gästen (mehrere Minuten)
```

`dist/client-packages/` wird von Git ignoriert. Ältere Builds darin ignorieren die Tests, die nur die Dateien von
`packaging/VERSION` auswählen.

### Woodpecker-Pipeline

Datei: `.woodpecker/client-packages.yml` (Woodpecker-3.x-Syntax). Die Schritte rufen nur die Skripte oben auf:

| Schritt | Läuft in | Zweck |
|---|---|---|
| `build-x86_64` | `golang:1.27.5-trixie`, per Digest gepinnt | `build.sh x86_64`: Binary und Pakete |
| `build-aarch64` | gleich | `build.sh aarch64` |
| `build-macos` | gleich | `build.sh darwin`: die beiden macOS-Binaries von `swarmblockctl` |
| `test-packages` | gleich | `install-tools.sh`, statische Prüfungen für beide Architekturen und die macOS-Binaries |
| `publish` | `alpine:3.22`, per Digest gepinnt | `publish.sh`; nur für `event: tag` mit `ref: refs/tags/v*` |

Auslöser: ein Push auf den Branch `go` oder `dev` baut und testet nur. Ein Tag `v*` baut, testet und veröffentlicht.
Pull-Requests lösen die Pipeline nie aus (kein `pull_request`-Ereignis in der `when`-Bedingung der Workflow-Datei).

Die Pipeline nutzt die eingebauten Woodpecker-Variablen `CI_FORGE_URL`, `CI_REPO_OWNER`, `CI_REPO_NAME` und
`CI_COMMIT_TAG`. Server, Eigentümer und Repository sind nirgends fest eingetragen.

`publish.sh` arbeitet in zwei Phasen.

Phase 1 prüft und lädt nichts hoch:

1. Jedes `.deb` und `.rpm` wird in seinem Register gesucht: `GET /api/packages/<Eigentümer>/debian/pool/stable/main/<Datei>`
   und `GET /api/packages/<Eigentümer>/rpm/package/<Name>/<Version>-1/<Architektur>`, `<Name>` ist `swarmblock-client` oder
   `swarmblockctl` (Routen aus dem
   Forgejo-Quelltext, nicht aus der Benutzerdokumentation). Fehlende Dateien werden zum Hochladen vorgemerkt; vorhandene
   werden geladen und ihr SHA-256 wird mit der lokalen Datei verglichen.
2. Das Release zum Tag wird abgefragt (`GET /api/v1/repos/<Eigentümer>/<Repository>/releases/tags/<Tag>`). Seine Assets
   werden ebenso verglichen; jedes Asset wird über seine `browser_download_url` geladen, aber nur, wenn die URL mit
   `CI_FORGE_URL` beginnt.

Weicht eine vorhandene Datei vom lokalen Bau ab, stoppt das Skript, nennt die Datei und lädt nichts hoch. Bauten sind nicht
bitgleich. Ein erneuter Lauf nach einem Teilfehler darf deshalb keine neuen Bytes neben alte stellen.

Phase 2 lädt hoch und hängt an, was fehlt:

3. Die `.deb`-Dateien nach `PUT /api/packages/<Eigentümer>/debian/pool/stable/main/upload`.
4. Die `.rpm`-Dateien nach `PUT /api/packages/<Eigentümer>/rpm/upload` (keine RPM-Gruppe).
5. Das Release, falls es noch nicht existiert (`POST /api/v1/repos/<Eigentümer>/<Repository>/releases`).
6. Die acht Pakete, die beiden macOS-Binaries und `SHA256SUMS` als Release-Assets (`POST .../releases/<id>/assets?name=...`).
   Die macOS-Binaries liegen in keinem Register.

Erneute Läufe mit identischen Dateien überspringen alles („identischer SHA-256“) und erzeugen keine Duplikate. Ein
fehlgeschlagener Aufruf (4xx oder 5xx) stoppt das Skript mit dem HTTP-Status. Ein 409 beim Hochladen bedeutet, dass während
des Laufs eine Datei erschienen und nicht verglichen worden ist; das Skript stoppt und sagt das.

Sicherheit: `CI_FORGE_URL` muss `https://` sein. `http://` ist nur für `127.0.0.1` und `localhost` erlaubt (für den Mock-Test).
curl folgt keinen Weiterleitungen, daher erreicht das Token nie ein Weiterleitungsziel. Der Tag muss
`v<MAJOR>.<MINOR>.<PATCH>` sein (nur Ziffern und Punkte; Vorabversionen werden abgelehnt) und `packaging/VERSION` entsprechen;
das Token darf keine Steuerzeichen enthalten. Beides wird vor jeder Anfrage geprüft.

### Repository-Test

`make client-packages-repo-test` (`tests/repo-test.sh`) prüft den Weg, auf dem Nutzer die Pakete bekommen, nur in Docker:

1. Es baut `packaging/VERSION` und eine nur für den Test gebaute nächste Patch-Version aus einer Kopie des Baums.
2. Es startet Forgejo 15.0.14 (festes Image, SQLite) in einem internen Docker-Netz, hinter einem TLS-Front, das für
   `git.ar21.de` antwortet, mit einer Test-CA. Es legt den Test-Besitzer `sebleh` und das Repository `swarmblock` nur in
   dieser Forgejo an. Nichts geht an git.ar21.de oder an einen anderen externen Dienst.
3. Es veröffentlicht die Version des Baums mit `publish.sh` im Alpine-Image der Pipeline.
4. Es startet Gäste mit Debian 12, Ubuntu 24.04 und Rocky Linux 9 (systemd als PID 1). Jeder Gast vertraut der Test-CA und
   bildet `git.ar21.de` auf das TLS-Front ab. Die Befehle stammen zur Laufzeit aus der englischen Anleitung
   (`docs/en/CLIENT.md`, Abschnitt „Paket-Repository einrichten“), der Test führt also aus, was die Anleitung ausgibt. Die deutsche Anleitung muss dieselben
   Befehle ausgeben; der Test prüft das.
5. Pro Gast: ein geänderter signierter Index (`InRelease`), ein geänderter `Packages`-Index und ein geändertes `.deb` (apt)
   bzw. eine geänderte `repomd.xml` und ein geändertes `.rpm` (dnf) werden abgelehnt; die Installation liefert die erwarteten
   Benutzer, Gruppen, Verzeichnisse und Units und keinen aktivierten Dienst; danach die Konfiguration aus den Beispielen und
   ein laufender Dienst (siehe Hinweis unten); die Aktualisierung auf 0.3.0 mit den Befehlen des Tests startet nur den
   laufenden Dienst neu; Entfernung und auf Debian und Ubuntu auch Purge behalten Konfiguration, Zustand und Benutzer.

Nicht abgedeckt: die Private Registry mit Token und die eigene CA aus Anhang C von `docs/de/SETUP.md` (die CA-Schritte sind die, die der Test für
seine eigene CA nutzt; die Token-Schritte werden nicht ausgeführt), x86_64-Pakete zur Laufzeit und ein echter Master. Der
Enforcer startet nicht ohne eingetragenen Client; der Test ersetzt nur seinen `ExecStart` durch ein Drop-in (`sleep infinity`),
damit das `try-restart` des Pakets beobachtet werden kann. Der echte Start des Enforcers wird hier nicht getestet.

Mit dem Test geprüft: die Suchrouten des Debian-Pools und die RPM-Paketroute liefern das Paket der Registry selbst (ein zweiter
Lauf überspringt identische Dateien), Hochladen, Release-Anlage und das Anhängen der Assets funktionieren, und ein vorhandenes
Release wird wiederverwendet. Nicht geprüft: der 409-Pfad, wenn während eines Laufs eine Datei auftaucht.

### Geheimnis und Berechtigungen

Dieses Geheimnis in Woodpecker für das Repository anlegen und für die Ereignisse `tag` und `push` freigeben (`push` ist für
die Image-Pushes auf `dev` nötig, siehe „Container-Images“ unten):

- Name: `forgejo_token`. Verwendet im Schritt `publish` als `FORGEJO_TOKEN`, als Header `Authorization: token` aus einer
  curl-Konfiguration auf stdin. Es wird nie ausgegeben und nie auf der Kommandozeile übergeben. Die Image-Push-Schritte nutzen
  es als Registry-Passwort.
- Forgejo: ein persönliches Zugriffstoken eines Benutzers mit Schreibrechten auf das Repository. Nötige Berechtigungen:
  `write:package` und `read:package` (Paket-Register), `write:repository` und `read:repository` (Releases und Tags). Ein eigenes Konto oder ein
  widerrufbares Token verwenden und kein persönliches Anmelde-Token wiederverwenden.

Der Schritt `publish` führt `publish.sh` aus dem getaggten Commit aus. Wer einen Tag `v*` pushen darf, kann diesen Schritt also
jedes Skript im Repository ausführen und das Token verwenden lassen. Dagegen:

- Forgejo: das Tag-Muster `v*` schützen (Repository-Einstellungen, geschützte Tags), damit nur vertrauenswürdige Benutzer solche
  Tags anlegen oder ändern können.
- Jeder mit Schreibrecht auf das Repository kann an das Token kommen: Ein gepushter Branch kann eine geänderte Pipeline
  enthalten, die das Geheimnis anfordert. Schreibrecht daher nur vertrauenswürdigen Personen geben.
- Woodpecker: das Geheimnis `forgejo_token` auf die Ereignisse `tag` und `push` beschränken. Den Image-Filter leer lassen:
  Der Schritt `publish` führt Befehle aus und ist kein Plugin, ein Filter würde ihm das Geheimnis vorenthalten.
- Ein Token eines eigenen Benutzers verwenden, der nur Paket- und Repository-Schreibrechte hat, keine weiteren und keine
  Administratorrechte; das Token wechseln, wenn Personen das Team verlassen.

Woodpecker-Einstellungen: x86_64-Runner mit Docker-Backend. Die Client-Pipeline braucht weder den privilegierten Modus noch den
Docker-Socket: die Container-Installationstests (`test-install.sh`) laufen nicht in der CI, sondern lokal mit
`make client-packages-install-test`. (Die Image-Pipeline braucht den privilegierten Modus, siehe „Container-Images“.)

## Container-Images

Dockerfile: `docker/master.Dockerfile` (Build-Kontext: Wurzelverzeichnis des Repositorys). Stufen:

- `build`: `golang:1.27.5-trixie` auf `$BUILDPLATFORM`, kreuzkompiliert `swarmblock-master` für `$TARGETOS`/`$TARGETARCH` mit
  `CGO_ENABLED=0`. Das Zustandsverzeichnis `/var/lib/swarmblock` wird mit Modus 0700 angelegt.
- `panel-build`: `node:22-bookworm` baut `web/` nach `web/dist`.
- `master-base` (distroless `static-debian12:nonroot`, ohne Shell, UID 65532, mit Schreibschutz des Wurzeldateisystems lauffähig;
  Zustand im Volume `/var/lib/swarmblock`), `master-panel` (ergänzt das Panel unter `/usr/share/swarmblock/panel`), `master`
  (Standard-Target),
- `panel`: `nginxinc/nginx-unprivileged:1.28-bookworm` liefert das Panel auf Port 8080.

Bouncer-Image: `docker/bouncer.Dockerfile`, Target `bouncer`. Die Stufe `build` kreuzkompiliert `swarmblock-bouncer` genauso
(`CGO_ENABLED=0`); das Zustandsverzeichnis `/var/lib/swarmblock-bouncer` wird mit Modus 0700 angelegt und gehört UID 65532.
Die Konfiguration liegt nicht im Image: sie wird unter `/etc/swarmblock/bouncer.toml` eingebunden (siehe `packaging/examples/bouncer.toml`).
Ports: 8443 Pull-Endpunkt, 8444 Agent-Endpunkt, 8445 Agent-Anmeldung; die Metriken bleiben auf Loopback.

Lokal bauen: `make images` baut für die Docker-Host-Plattform (`IMAGE_PLATFORM`) mit `BUILDX` (Standard `docker buildx`) und lädt die
Images als `swarmblock-master:latest`, `swarmblock-master:panel`, `swarmblock-panel:latest` und `swarmblock-bouncer:latest` (`IMAGE_NS` ändert das Präfix).
Beide Architekturen baut Woodpecker.

Datei: `.woodpecker/docker-images.yml`. Sie baut die Images und lädt sie in das Forgejo-Container-Register
`git.ar21.de/sebleh/` hoch:

| Image | Target | Tags beim Push auf `dev` | Tags beim Tag `v<Version>` |
|---|---|---|---|
| `swarmblock-master` | `master` | `dev` | `<Version>`, `latest` |
| `swarmblock-master` | `master-panel` | `dev-panel` | `<Version>-panel`, `panel` |
| `swarmblock-panel` | `panel` (nginx) | `dev` | `<Version>`, `latest` |
| `swarmblock-bouncer` | `bouncer` | `dev` | `<Version>`, `latest` |

`<Version>` ist der Tag ohne `v`. Der Tag muss `v<MAJOR>.<MINOR>.<PATCH>` sein (keine Vorabversion, wie bei den Client-Paketen).
Der Schritt `prepare-tags` prüft ihn zuerst; die Push-Schritte lesen die geprüften Tags aus Dateien (Plugin-Einstellung
`tags_file`), der Tag wird also nie in eine Einstellung geschrieben.

Auslöser:

- Ein Tag `v*` schiebt die Release-Tags (und die `-panel`-Varianten des Masters).
- Ein Push auf den Branch `dev` schiebt die `dev`-Tags.
- Pushes auf andere Branches (darunter `go`) bauen nur (`dry_run`). Pull-Requests lösen diese Pipeline nie aus. Diese Schritte
  haben keinen Registry-Login und kein Geheimnis.

Plattformen: `linux/amd64,linux/arm64` (ein Eintrag im Block `variables`, `&platform`). Die Bau-Stufen laufen auf der
Build-Plattform und kreuzkompilieren, daher ist keine QEMU-Emulation nötig.

Builder: das offizielle Plugin `woodpeckerci/plugin-docker-buildx`, ohne Version, damit es zum Eintrag in der Server-Liste
der privilegierten Plugins passt (unten).

Was der Betreiber einrichten muss:

- Das Geheimnis `forgejo_token` muss auch für das Ereignis `push` freigegeben sein, weil die Dev-Pushes es brauchen (siehe
  „Geheimnis und Berechtigungen“ oben).
- Das Token braucht `write:package`.
- In Forgejo den Branch `dev` und die Tags `v*` schützen. Wer dorthin pushen darf, kann Images unter dem Konto des Eigentümers
  veröffentlichen.
- Das Plugin braucht den privilegierten Modus (es startet `dockerd`). Ein Server-Admin erlaubt das einmal für alle
  Repositories in der Liste `WOODPECKER_PLUGINS_PRIVILEGED`, mit dem Eintrag `woodpeckerci/plugin-docker-buildx`. Der Eintrag muss
  zum Image in der Pipeline passen. Das Repository muss nicht als vertrauenswürdig markiert sein. Auch reine Bau-Läufe
  laufen privilegiert, daher sollten nur vertrauenswürdige Benutzer auf Branches pushen dürfen.

## Prüfungen vor einem Release

Woodpecker ist die einzige CI und baut die Pakete und Images. Die Prüfungen des Codes laufen lokal in Containern:

- `make check` (`gofmt`, `go vet`, `go test`), `make race`, `make test-root`, `make vuln`, `make web`, `make migrations`,
  `make bouncer-cross` (FreeBSD und Windows), `make lint-ci`.
- Die Kerneltests des Enforcers werden übersprungen, wenn nicht `SWARMBLOCK_NFT_TEST=1` (nftables) oder
  `SWARMBLOCK_IPSET_TEST=1` (iptables und ipset) gesetzt ist. Sie brauchen `NET_ADMIN` und die Firewall-Werkzeuge.

## Hinweise und Grenzen

- Die Gruppe `docker` ist nicht in `sysusers.d` deklariert, und keine Mitgliedschaft von `swarmblock-docker` darin wird dauerhaft
  angelegt. Der RPM-Builder macht jede `m`-Zeile zu einer harten `Requires` auf die Gruppe, was Installationen auf Hosts ohne Docker
  verhindern würde. Der Docker-Socket ist root-äquivalent; daher bekommt nur der laufende Leser die Gruppe, über
  `SupplementaryGroups=docker` in seiner Unit. Docker muss installiert sein, bevor der Leser startet; existiert die Gruppe nicht,
  scheitert der Unit-Start in systemd (Status 216/GROUP). Das Skript nach der Installation legt keine Mitgliedschaft an und warnt
  auch nicht bei fehlender Gruppe. Benutzer und Verzeichnisse werden in jedem Fall angelegt.
- Die `.rpm`-Dateien sind nicht signiert (kein `rpmsign`-Schritt). Die von Forgejo erzeugte Repo-Datei (`/api/packages/<Eigentümer>/rpm.repo`)
  setzt `gpgcheck=1`, wodurch dnf diese Pakete ablehnt. Die dnf-Schritte in [docs/de/CLIENT.md](../docs/de/CLIENT.md) setzen daher
  `gpgcheck=0` und `repo_gpgcheck=1` und verwenden dieselbe `baseurl` und `gpgkey` wie die erzeugte Datei. Noch nicht getestet: die
  Prüfung der Metadaten-Signatur mit einem veröffentlichten Paket. Nie beide Prüfungen zugleich abschalten.
- nfpm schreibt nur die in `nfpm.yaml` deklarierten Abhängigkeiten; auf dem Build-Host läuft keine automatische Erkennung.
- `sysusers.d/swarmblock.conf` enthält auch die Benutzer des Remote-Bouncers (`swarmblock-bouncer`) und des Docker-Lesers. Ein
  späteres eigenes Bouncer-Paket würde dieselbe Datei ausliefern, was zu einem Konflikt führt. Die Datei erst dann aufteilen.
- Die Compose-Datei und die Master-Beispiele verweisen auf Admin-Einstellungen (`admin_listen`, `admin_panel_dir`, ...), die die
  Go-Master-Konfiguration noch nicht liest. Sie prüfen, sobald die Admin-Konfiguration des Go-Masters gebaut ist.
- Der Pull-Endpunkt des Remote-Bouncers nutzt ein gewöhnliches PEM-Zertifikat (`cert_file`, `key_file`), weil Verbraucher wie
  curl, nginx oder Traefik keine ML-DSA-65-Zertifikate prüfen können. Die Schlüsselvereinbarung ist nur `X25519MLKEM768`, und es
  gibt nur TLS 1.3, ohne klassischen Rückfall. Das ist die dokumentierte Ausnahme von der ML-DSA-65-Regel für eigene Pfade (ADR-0028).
- Der Bouncer-Agent ermittelt die Standard-Gateways selbst aus der Routing-Tabelle des Hosts; `never_block` braucht nur die
  übrigen Adressen.
- Unter Windows läuft der Bouncer-Agent in einem Prozess (Abruf und Anwenden gemeinsam), weil die Rechtetrennung
  Peer-Anmeldedaten braucht, die Windows nicht liefert.
