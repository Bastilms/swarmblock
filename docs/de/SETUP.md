[English](../en/SETUP.md) | Deutsch

# swarmblock – Einrichtungsanleitung (Go-Version)

> **Neue Einrichtung, kein Upgrade.** Die Go-Version aktualisiert die Rust-Version (0.1.2) nicht. Eine Go-Installation ist
> eine neue Einrichtung: neue Schlüssel, neue Datenbank, und jeder Client und Bouncer registriert sich neu. Übernimm nichts
> aus einer Rust-Installation (Schlüssel, Datenbank, `swarmblockd`-Konfiguration).

Diese Anleitung ist als Liste von Befehlen geschrieben. Kopiere sie in der angegebenen Reihenfolge. Jeder Schritt endet mit
der erwarteten Ausgabe oder einer Prüfung. Werte in spitzen Klammern wie `<master-host>` musst du vor dem Befehl durch deine
eigenen Werte ersetzen. Schlüssel und Standardwerte stammen aus dem Code: `internal/master/config.go`,
`internal/client/config.go`, `internal/enforce/config.go`, `internal/bouncer/config.go` und die Befehlshilfe in
`cmd/*/main.go`. Wie die Teile zusammenarbeiten, erklärt [ARCHITECTURE.md](ARCHITECTURE.md).

Inhalt:

1. [Überblick](#1-überblick)
2. [Software beschaffen](#2-software-beschaffen)
3. [Master](#3-master)
4. [Administration](#4-administration)
5. [Zone, Policy und Enrollment-Token](#5-zone-policy-und-enrollment-token)
6. [Client](#6-client)
7. [Szenarien](#7-szenarien)
8. [Testangriff](#8-testangriff)
9. [Betrieb](#9-betrieb)
10. [Bouncer](#10-bouncer)
11. [Peering, Community-Master, Access-Master](#11-peering-community-master-access-master)
12. [Fehlerbehebung](#12-fehlerbehebung)

---

## 1. Überblick

### 1.1 Was wo läuft

```
 Clients und Bouncer                                     Administratoren
 ┌──────────────────────────┐                            ┌──────────────────────────┐
 │ swarmblock-client-Daemon │ --- 7443 gegenseitiges TLS >│                          │
 │  (Logs, Erkennung)       │      Signale, Heartbeats,  │ swarmblock-master        │ <-- 8443, Loopback
 │                          │      signierte Sperrlisten │  (Bewertung, Sperren,    │     swarmblockctl,
 │ swarmblock-enforcer      │ --- 7444 einmal, Token ---> │   Speicher, Listen)      │     Panel
 │  (lokal, nftables)       │      Registrierung         │                          │
 └──────────────────────────┘                            └──────────────────────────┘
                                                                 ^
 Remote-Bouncer (Kapitel 10) ----- 7443 / 7444 -----------------┘
 Monitoring ----- 9464 (Metriken, standardmäßig Loopback) ----> Master
```

- Der Client-Daemon liest Logs, erkennt Angriffe und sendet Signale über Port 7443 an den Master (gegenseitiges TLS).
- Der Master entscheidet, welche Adressen gesperrt werden. Er schickt die signierte Sperrliste über dieselbe Verbindung zurück.
- Der Enforcer ist ein eigener Prozess auf dem Client-Host. Er setzt die Liste mit nftables um. Er hört nur auf einem Unix-
  Socket (`/run/swarmblock/enforcer.sock`), nicht im Netzwerk.
- Die Registrierung ist die einzige Nutzung von Port 7444. Sie nimmt ein Token entgegen und wird danach nicht mehr benutzt.
- Die Administration läuft über die Admin-API auf Port 8443. Halte sie auf Loopback oder in einem Admin-Netz mit HTTPS.

### 1.2 Ports und Richtungen

| Port | Wo | Einstellung | Standard im Code | Wer verbindet sich | Hinweis |
|---|---|---|---|---|---|
| 7443/tcp | Master | `client_listen` | `0.0.0.0:7443` | Clients, Bouncer | gegenseitiges TLS mit ML-DSA-65-Client-Zertifikaten |
| 7444/tcp | Master | `enroll_listen` | `0.0.0.0:7444` | Clients, Bouncer | nur bei der Registrierung; Server-TLS, kein Client-Zertifikat |
| 8443/tcp | Master | `admin_listen` | leer (keine Admin-API) | Administratoren | diese Anleitung setzt `127.0.0.1:8443` |
| 9464/tcp | Master | `metrics_listen` | `127.0.0.1:9464` | Monitoring | Klartext-HTTP, standardmäßig nur Loopback |
| 7443/tcp | Client | `master.addr` | – | Client-Daemon | ausgehende Verbindung zum Master |
| (keiner) | Client | `/run/swarmblock/enforcer.sock` | Unix-Socket | Client-Daemon | nur lokal, kein Netzwerkport |

Firewall: Öffne 7443 und 7444 am Master für die Client-Netze. Öffne 8443 und 9464 nicht für das öffentliche Netz.
Lass keine andere eingehende Verbindung zum Master zu.

Die Admin-API und der Metrik-Endpunkt sind Klartext-HTTP, wenn kein Zertifikat konfiguriert ist, und dann nur über Loopback.

### 1.3 Checkliste

Arbeite die Kapitel in dieser Reihenfolge ab. Jede Zeile ist ein Kapitel.

- [ ] 2 Software beschaffen: Pakete, Images oder `make build`.
- [ ] 3 Master: Passphrase, `master.toml`, `init`, Start, Prüfung.
- [ ] 4 Administration: API-Token, `ctl.toml`, erster Benutzer mit Zwei-Faktor-Code, Panel, Rollen.
- [ ] 5 Zone, Policy, Enrollment-Token.
- [ ] 6 Client: Paket, `client.toml`, `enforcer.toml`, Registrierung, Dienste, Freigabe.
- [ ] 7 Szenarien: Paket signieren, auf den Master legen, verteilen oder ein lokales Paket nutzen.
- [ ] 8 Testangriff: eine Test-Adresse sperren und prüfen.
- [ ] 9 Betrieb: Status, Alarme, Dry-Run, Allowlists, Sperren aufheben, Sicherung, Updates.
- [ ] 10 Bouncer (nur, wenn du einen nutzt).
- [ ] 12 Fehlerbehebung, wenn etwas nicht der erwarteten Ausgabe entspricht.

Kapitel 11 betrifft Peering, den Community-Master, den Access-Master und den Beitritt zu einer Community. Überspringe es, wenn du es nicht brauchst.

### 1.4 Voraussetzungen

- **Betriebssystem:** Linux mit systemd für die systemd-Variante. Docker oder Colima für die Container-Variante.
  Der Client läuft auf FreeBSD und Windows über den Bouncer-Agenten (Kapitel 10), nicht als Client-Daemon.
- **Architektur:** x86_64 oder aarch64 (arm64) für die Pakete und Images.
- **Firewall:** nftables für das Standard-Backend. Das Paket empfiehlt es. Die Backends iptables/ipset und ufw brauchen
  weitere Werkzeuge, die das Paket nicht deklariert (siehe 6.4).
- **Zeit:** Die Uhren aller Rechner müssen synchron sein (NTP oder chrony). Listen und Signale tragen Zeiten, und Signale,
  die älter als `signal_window` (standardmäßig 10 Minuten) sind, werden abgelehnt. Prüfe mit `timedatectl status` und suche
  nach `System clock synchronized: yes`.
- **Docker-Variante:** Docker Engine mit dem Compose-Plugin (`docker compose version` gibt eine Version aus).
- **Bau aus dem Quellcode:** nur Docker. Das Makefile führt die Go-Werkzeuge in einem Container aus. Auf dem Host wird nichts installiert.
- **Wer braucht root:** Installation, Registrierung (`swarmblock-client enroll` als root) und Firewall. Daemon, Master und
  Bouncer laufen unter ihren eigenen Benutzern.

---

## 2. Software beschaffen

Es gibt vier Wege, die Software zu beschaffen. Wähle einen:

| Weg | Wofür | Abschnitt |
|---|---|---|
| Pakete `swarmblock-client` (`.deb`, `.rpm`) | jeder Client-Host | 2.1 |
| Pakete `swarmblockctl` (`.deb`, `.rpm`) | Admin-Arbeitsstation, mit oder ohne Client | 2.1 |
| Container-Images | Master mit Docker Compose | 2.2 |
| Binaries aus `make build` | Master mit systemd, Bouncer oder Client ohne Pakete | 2.3 |
| Client-Pakete aus dem Quellcode | eigenes Paket-Repository | 2.4 |

Release-Tags sind `v<VERSION>`. Die aktuelle Version steht in `packaging/VERSION`. Prüfe sie:

```sh
cat packaging/VERSION
```

Erwartete Ausgabe (zum Zeitpunkt der Erstellung):

```
0.2.1
```

Nur der Client gibt seine Version aus (2.1); die anderen Binaries geben noch keine Version aus. Für sie ist die Version im Dateinamen der Pakete und im Tag der Images die einzige Versionsangabe.

### 2.1 Client-Pakete aus der Forgejo-Registry

Die Registry ist `https://git.ar21.de/api/packages/sebleh/`. Pakete erscheinen dort, nachdem der erste Release-Tag
(`v<VERSION>`) veröffentlicht wurde. Bis dahin sind die Repositories leer und liefern `404`. Prüfe mit:

```sh
curl -s -o /dev/null -w "%{http_code}\n" https://git.ar21.de/api/packages/sebleh/debian/dists/stable/Release
```

Erwartete Ausgabe nach dem ersten Release: `200`. Vor dem ersten Release: `404`. Baue die Pakete dann selbst (2.4).

#### Debian und Ubuntu (apt)

Als root oder mit `sudo` ausführen. Nichts ersetzen; die Werte sind die Registry dieses Projekts.

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc \
  https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

Prüfung:

```sh
apt-cache policy swarmblock-client | head -3
```

Erwartete Ausgabe: eine Zeile `Installed:` oder `Candidate:` mit der Version des Pakets (zum Beispiel `0.2.1-1`) und eine
Quellzeile, die `git.ar21.de` nennt.

#### Rocky, Alma, RHEL 9 (dnf)

Die erzeugte Repository-Datei der Registry setzt `gpgcheck=1`. Die `.rpm`-Dateien sind nicht signiert, daher würde dnf sie
ablehnen. Die Datei unten setzt deshalb `gpgcheck=0` und behält `repo_gpgcheck=1`, das die signierten Repository-Metadaten
prüft. Setze nie beide auf `0`.

```sh
sudo tee /etc/yum.repos.d/swarmblock.repo >/dev/null <<'EOF'
[swarmblock]
name=swarmblock - Forgejo git.ar21.de
baseurl=https://git.ar21.de/api/packages/sebleh/rpm
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=https://git.ar21.de/api/packages/sebleh/rpm/repository.key
EOF
sudo dnf install swarmblock-client
```

Prüfung:

```sh
rpm -q swarmblock-client
```

Erwartete Ausgabe: `swarmblock-client-0.2.1-1.x86_64` (oder `.aarch64`).

Meldet `dnf` oder `apt` einen Signatur- oder Prüfsummenfehler, halte an und prüfe die Schlüssel-URL und die Registry, bevor du
eine Einstellung änderst. Beide Paketverwalter lehnen einen geänderten Index und ein geändertes Paket ab; schalte die Prüfung
nicht ab, um an einem solchen Fehler vorbeizukommen.

Die installierte Version des Clients zeigt `swarmblock-client --version` an; die Ausgabe ist `swarmblock-client` gefolgt von der Version des Pakets ohne den Zusatz `-1`.

#### Private Registry oder eigene Zertifizierungsstelle

Die Registry oben ist öffentlich: Es braucht weder ein Token noch ein zusätzliches Zertifikat. Zwei Fälle weichen ab.

- Dein eigenes Forgejo verwendet ein Zertifikat einer eigenen Zertifizierungsstelle (CA). Installiere dieses CA-Zertifikat
  zuerst und führe danach die Schritte oben mit deinem Host-Namen aus. Auf Debian und Ubuntu: kopiere das Zertifikat nach
  `/usr/local/share/ca-certificates/` (der Dateiname endet auf `.crt`) und führe `sudo update-ca-certificates` aus. Auf Rocky,
  Alma und RHEL: kopiere es nach `/etc/pki/ca-trust/source/anchors/` und führe `sudo update-ca-trust` aus.
- Dein Forgejo hat private Pakete. Ohne Token antwortet die Registry dann mit `401` oder `404`. Erstelle ein persönliches
  Zugriffs-Token eines Benutzers mit Lesezugriff auf die Pakete, nur mit dem Recht `read:package`. Schreibe es nicht in eine
  Befehlszeile, denn es landet dann in der Shell-Historie. Lege es in eine Datei, die nur root lesen kann, und bearbeite die
  Datei im Editor, damit das Token nicht in der Shell erscheint.

Auf Debian und Ubuntu, nach den Schritten oben (ersetze den Host-Namen, falls deiner abweicht):

```sh
sudo install -d -m 0700 /etc/apt/auth.conf.d
sudo touch /etc/apt/auth.conf.d/swarmblock.conf
sudo chmod 0600 /etc/apt/auth.conf.d/swarmblock.conf
sudoedit /etc/apt/auth.conf.d/swarmblock.conf
```

Die Datei hat drei Zeilen. Ersetze im Editor `<user>` und `<token>`:

```text
machine git.ar21.de
login <user>
password <token>
```

Auf Rocky, Alma und RHEL öffne `/etc/yum.repos.d/swarmblock.repo` mit `sudoedit` und füge diese zwei Zeilen im Abschnitt
`[swarmblock]` ein, mit denselben ersetzten Platzhaltern. Danach darf nur root die Datei lesen:

```text
username=<user>
password=<token>
```

```sh
sudo chmod 0600 /etc/yum.repos.d/swarmblock.repo
```

#### Aktualisieren mit apt

```sh
sudo apt-get update
sudo apt-get install swarmblock-client
```

Das Installationsskript startet die Dienste neu, die laufen, und nur diese. Konfiguration, Schlüssel und Benutzer bleiben
erhalten. Dienste, die gestoppt sind, bleiben gestoppt.

#### Aktualisieren mit dnf

```sh
sudo dnf upgrade --refresh swarmblock-client
```

`--refresh` liest die Metadaten der Registry erneut. Ohne diese Option kann dnf Metadaten verwenden, die älter als 48 Stunden
sind, und meldet dann keine neue Version.

#### Entfernen mit apt

```sh
sudo apt-get remove swarmblock-client
```

Das Entfernen stoppt und deaktiviert die drei Dienste und entfernt die Dateien des Pakets. Es behält `/etc/swarmblock`, die
Zustandsverzeichnisse `/var/lib/swarmblock*` und die Benutzer, weil sie die Schlüssel enthalten.

#### Vollständig entfernen mit apt

```sh
sudo apt-get purge swarmblock-client
```

Das Paket hat keine eigenen Konfigurationsdateien, daher behält purge dieselben Dateien und Benutzer wie remove. Lösche sie
im nächsten Abschnitt von Hand, und nur, wenn dieser Client nicht mehr gebraucht wird.

#### Client-Zustand von Hand löschen

Dies löscht die Konfiguration, die Schlüssel und die Benutzer dieses Clients. Die Schlüssel lassen sich danach nicht
wiederherstellen. Führe es nur auf einem Client aus, den du außer Betrieb nimmst:

```sh
sudo rm -rf /etc/swarmblock /var/lib/swarmblock /var/lib/swarmblock-enforcer
sudo userdel swarmblock-enforcer
sudo userdel swarmblock-docker
sudo userdel swarmblock
```

#### Entfernen mit dnf

```sh
sudo dnf remove swarmblock-client
```

Wie das Entfernen mit apt oben, einschließlich dessen, was erhalten bleibt. dnf kennt kein purge; lösche die oben genannten
Dateien von Hand.

#### Was das Paket installiert

- `/usr/bin/swarmblock-client`
- die Units `swarmblock-client.service`, `swarmblock-enforcer.service` und `swarmblock-docker-reader.service` in
  `/usr/lib/systemd/system/`
- `/usr/lib/sysusers.d/swarmblock.conf` und `/usr/lib/tmpfiles.d/swarmblock.conf`
- Beispielkonfigurationen und Lizenzdateien in `/usr/share/doc/swarmblock-client/`

Es installiert keine `/etc/swarmblock/client.toml` oder `enforcer.toml`. Es startet keinen Dienst. Das Installationsskript legt
Benutzer und Verzeichnisse an und führt `daemon-reload` aus.

| Benutzer | Zweck |
|---|---|
| `swarmblock` | Client-Daemon, Gruppe `swarmblock` |
| `swarmblock-enforcer` | Enforcer; Mitglied der Gruppe `swarmblock`; Socket-Modus 0660 in `/run/swarmblock` (0750) |
| `swarmblock-docker` | Docker-Log-Leser; bekommt die Gruppe `docker` nur, während er läuft |

Master und Remote-Bouncer haben eigene Benutzer. Sie werden durch ihre eigene Installation angelegt (Kapitel 3 und 10), nicht
durch das Client-Paket.

Prüfe die Benutzer nach der Installation:

```sh
id swarmblock && id swarmblock-enforcer
```

Erwartete Ausgabe: zwei Zeilen mit `uid=` und `gid=`. Die Zeile des Enforcers enthält `groups=` mit `swarmblock`.

Der Docker-Log-Leser braucht die Gruppe `docker`. Installiere Docker, bevor du diese Unit startest. Ohne Docker schlägt die
Unit mit dem Status `216/GROUP` fehl.

#### swarmblockctl auf einer Admin-Arbeitsstation

`swarmblockctl` hat ein eigenes Paket. Installiere es auf der Arbeitsstation, die den Master verwaltet, mit oder ohne Client.
Es ist ab `v0.2.1` verfügbar. Mit dem oben eingerichteten Repository:

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
```

Das Paket installiert nur `/usr/bin/swarmblockctl` und die Lizenzdateien in `/usr/share/doc/swarmblockctl/`. Es hat keine
Abhängigkeiten, startet keinen Dienst und legt keinen Benutzer an. Prüfe:

```sh
swarmblockctl --help | head -n 1
```

Erwartete Ausgabe: `usage: swarmblockctl [options] <command> [arguments] [options]`.

Die Installationstests decken Debian 12, Debian 13, Ubuntu 24.04, Ubuntu 26.04 und Rocky Linux 9 ab.

### 2.2 Container-Images

Die Images werden nach `git.ar21.de/sebleh/` übertragen, wenn ein Release-Tag gebaut wird. Es gibt zwei Varianten des Masters:

| Image | Inhalt | Tag nach einem Release | Lokaler Build-Tag |
|---|---|---|---|
| `git.ar21.de/sebleh/swarmblock-master` | nur Master, ohne Panel | `0.2.1`, `latest` | `swarmblock-master:latest` |
| `git.ar21.de/sebleh/swarmblock-master` | Master mit eingebautem Webpanel | `0.2.1-panel`, `panel` | `swarmblock-master:panel` |
| `git.ar21.de/sebleh/swarmblock-panel` | statisches Panel hinter nginx, Port 8080 | `0.2.1`, `latest` | `swarmblock-panel:latest` |

Ziehe ein Release-Image (ersetze die Version durch die in `packaging/VERSION`):

```sh
docker pull git.ar21.de/sebleh/swarmblock-master:0.2.1
```

Die erwartete Ausgabe endet mit `Status: Downloaded newer image for git.ar21.de/sebleh/swarmblock-master:0.2.1` (oder
`Image is up to date`).

Baue vor dem ersten Release die Images auf deinem Docker-Host (2.3 erklärt die Docker-Voraussetzungen):

```sh
cd <repository-path>
make images
docker image ls swarmblock-master
```

Erwartete Ausgabe: eine Zeile mit `swarmblock-master` und den Tags `latest` und `panel`.

Die Compose-Datei in Kapitel 3.1 nutzt `MASTER_IMAGE` für den Image-Namen. Der Standard ist `swarmblock-master:latest`.

### 2.3 Aus dem Quellcode mit `make` bauen

Voraussetzungen auf dem Build-Host: `git`, `make`, Docker (oder Colima). Go wird auf dem Host nicht gebraucht, weil das
Makefile es im Image `golang:1.27.5-trixie` ausführt.

```sh
git clone --branch <branch> <repository-url> swarmblock
cd swarmblock
make check
make build
```

Ersetze `<branch>` durch den Branch, den du baust (zum Beispiel `go`), und `<repository-url>` durch die Repository-URL. Ab jetzt
laufen die Befehle im Repository-Verzeichnis; `<repository-path>` ist dieses Verzeichnis.

- `make check` führt `gofmt`, `go vet` und die Tests aus. Erwartete Ausgabe: die letzte Zeile der Testausgabe ist `ok` für
  jedes Paket, und keine Zeile beginnt mit `FAIL`.
- `make build` schreibt die statischen Binaries für die Docker-Host-Plattform nach `dist/bin/`.

Prüfung:

```sh
ls dist/bin
dist/bin/swarmblock-master; echo "exit=$?"
```

Erwartete Ausgabe des ersten Befehls: die Binaries `swarmblock-bouncer`, `swarmblock-client`, `swarmblock-master` und `swarmblockctl`. Der zweite Befehl gibt den Hilfetext aus,
der mit `usage: swarmblock-master <command>` beginnt, und dann `exit=1`. Exit-Code 1 ohne Argumente ist richtig.

Installiere die Binaries auf dem Host, auf dem sie laufen. Die Pfade passen zu den systemd-Units in `packaging/systemd/`:

```sh
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
sudo install -m 0755 dist/bin/swarmblock-client /usr/bin/swarmblock-client
```

Der Master hat kein Paket. Installiere seine Unit ebenfalls aus dem Repository (3.2.4). Der Bouncer entsteht im selben Lauf: `make build` baut `swarmblock-bouncer` und auch `swarmblockctl`. Auf einer Admin-Arbeitsstation installiere `swarmblockctl` stattdessen aus den Paketen (2.1).

### 2.4 Client-Pakete aus dem Quellcode

Nutze das, wenn du ein eigenes Paket-Repository betreibst oder die `.deb`- und `.rpm`-Dateien deines eigenen Builds willst.

```sh
cd <repository-path>
make client-packages
make client-packages-test
ls dist/client-packages
```

Erwartete Ausgabe des letzten Befehls: acht Dateien, die `.deb` und die `.rpm` von `swarmblock-client` und von
`swarmblockctl`, mit den Namen `swarmblock-client_<VERSION>-1_<arch>.deb`, `swarmblock-client-<VERSION>-1.<arch>.rpm`,
`swarmblockctl_<VERSION>-1_<arch>.deb` und `swarmblockctl-<VERSION>-1.<arch>.rpm`, für `x86_64` und `aarch64`. Die Tests
geben keine Zeile `FAIL` aus.

Installiere eine Paketdatei auf einem Test-Host. Anders als `dpkg -i` und `rpm -i` installieren diese Befehle auch die
Abhängigkeiten (`systemd` und das empfohlene `nftables`):

```sh
sudo apt-get install ./dist/client-packages/swarmblock-client_<VERSION>-1_<arch>.deb    # Debian, Ubuntu; arch amd64 oder arm64
sudo dnf install ./dist/client-packages/swarmblock-client-<VERSION>-1.<arch>.rpm         # Rocky, Alma, RHEL; arch x86_64 oder aarch64
```

Tests: `make client-packages-install-test` installiert die Pakete in Containern mit `debian:12-slim` und `rockylinux:9`.
`make client-packages-repo-test` durchläuft den Weg aus 2.1 vollständig in Containern: eine lokale Forgejo mit dem Test-Besitzer
und Token, Gäste mit Debian 12, Ubuntu 24.04 und Rocky Linux 9 mit systemd, die Installation mit den Befehlen dieser Anleitung,
einen geänderten Index oder ein geändertes Paket, die abgelehnt werden müssen, die Aktualisierung und die Entfernung. Er braucht
Docker, lädt die Gast-Images nach, falls sie fehlen, und dauert mehrere Minuten.

---

## 3. Master

Der Master hält die CA, den Signierschlüssel und die Datenbank. Er läuft als eigener Benutzer `swarmblock-master` mit dem
Zustandsverzeichnis `/var/lib/swarmblock-master`. Er läuft nie als root: `init`, `token create`, `api-token create`,
`scenario sign` und `peer export` laufen als dieser Benutzer (`sudo -u swarmblock-master ...` oder `systemd-run` mit `User=`).
Der Zustand des Clients (`/var/lib/swarmblock`) ist getrennt, daher kann ein Host beides ausführen, auch wenn ein eigener Host
die einfachere Einrichtung ist.

Wähle eine Variante. Beide nutzen dieselben `master.toml`-Schlüssel (3.3) und dasselbe `init`:

- **3.1 Docker Compose:** das Container-Image mit der Compose-Datei des Repositorys.
- **3.2 systemd:** das Binary und die gehärtete Unit auf einem Linux-Host.

### 3.1 Master mit Docker Compose

Die Compose-Datei ist `packaging/docker-compose.yml` im Repository. Sie startet den Master mit der Keystore-Passphrase als
Docker-Secret. Arbeite in einem eigenen Verzeichnis, damit das Repository unverändert bleibt.

#### 3.1.1 Verzeichnis und Passphrase

Ersetze `<repository-path>` durch den Pfad deines Checkouts (2.3).

```sh
mkdir -p ~/swarmblock-master/config ~/swarmblock-master/secrets
cp <repository-path>/packaging/docker-compose.yml ~/swarmblock-master/docker-compose.yml
cd ~/swarmblock-master
chmod 0700 secrets
openssl rand -base64 32 > secrets/keystore_passphrase
sudo chown 65532:65532 secrets/keystore_passphrase
chmod 0600 secrets/keystore_passphrase
ls -ln secrets/keystore_passphrase
```

Erwartete Ausgabe des letzten Befehls: `-rw------- 1 65532 65532 ... secrets/keystore_passphrase`.

Das Master-Image läuft als UID 65532. Dieser Benutzer muss die Secret-Datei besitzen, sonst kann der Container sie nicht lesen.
**Bewahre eine Kopie der Passphrase in deinem Passwort-Manager auf. Geht sie verloren, lassen sich die Schlüssel und die
Datenbank nicht mehr öffnen, und jeder Client muss sich neu registrieren.** Die Passphrase muss mindestens 16 Zeichen haben.

#### 3.1.2 `master.toml` für den Container

Lege `~/swarmblock-master/config/master.toml` an. Die Pfade im Container sind fest: das Secret liegt unter
`/run/secrets/keystore_passphrase`, der Zustand im Volume `/var/lib/swarmblock`.

```sh
cd ~/swarmblock-master
cat > config/master.toml <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock"
passphrase_file = "/run/secrets/keystore_passphrase"
server_names = ["master.example.org"]
enroll_public_endpoint = "master.example.org:7444"
TOML
grep -c "" config/master.toml
```

Erwartete Ausgabe: `5`. Ersetze `master.example.org` durch den Namen, über den die Clients den Master erreichen. Der Name muss in
`server_names` stehen. Nicht aufgeführte Schlüssel bekommen ihre Standardwerte (3.3). Im Container hören die Standardwerte auf
`0.0.0.0:7443` und `0.0.0.0:7444`, die die Compose-Datei veröffentlicht.

#### 3.1.3 Image, init und Start

Setze den Image-Namen. Nutze das Release-Image oder das Image, das du in 2.2 gebaut hast (`swarmblock-master:latest`):

```sh
export MASTER_IMAGE=git.ar21.de/sebleh/swarmblock-master:0.2.1
# oder für einen lokalen Build:
# export MASTER_IMAGE=swarmblock-master:latest
docker compose config --quiet && echo "compose file ok"
docker compose run --rm master init --config /etc/swarmblock/master.toml
echo "exit=$?"
docker compose up -d master
docker compose ps
docker compose logs --tail 5 master
```

Erwartete Ausgabe:

- `compose file ok`
- `exit=0` nach `init`
- `docker compose ps` listet den Dienst `master` mit dem Status `running`
- die Log-Zeilen enthalten `master running` mit `master=master-1`

Ein zweites `init` muss mit `master already initialised` fehlschlagen. Führe `docker compose run --rm master init ...` nur einmal aus.

Die Compose-Datei veröffentlicht `7443` und `7444` auf allen Schnittstellen und den Admin-Port `8443` nur auf `127.0.0.1`. Die
Admin-API gehört nicht zur minimalen Konfiguration. Kapitel 4 fügt sie hinzu. Sie braucht eine Zertifikatsdatei im Container,
und Compose mountet nur `master.toml` und das Secret. Ergänze daher die Zertifikats-Mounts in deiner Arbeitskopie von
`docker-compose.yml` (4.5). 

### 3.2 Master als systemd-Dienst

#### 3.2.1 Benutzer, Verzeichnisse und Passphrase

Installiere die Benutzer und Verzeichnisse der Pakete. Führe dies im Repository-Verzeichnis auf dem Master-Host aus:

```sh
cd <repository-path>
sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
sudo systemd-sysusers swarmblock.conf
sudo systemd-tmpfiles --create swarmblock.conf
id swarmblock-master
sudo install -d -m 0700 -o swarmblock-master -g swarmblock-master /var/lib/swarmblock-master
```

Erwartete Ausgabe von `id`: eine Zeile mit `uid=` und `gid=` für `swarmblock-master`. Der letzte Befehl legt das
Zustandsverzeichnis für das erste `init` an; die Unit legt es bei jedem Start selbst an.

Lege die Keystore-Passphrase an. **Bewahre eine Kopie im Passwort-Manager auf (siehe 3.1.1).** Die Passphrase muss mindestens
16 Zeichen haben.

```sh
sudo install -d -m 0755 /etc/swarmblock
openssl rand -base64 32 | sudo tee /etc/swarmblock/passphrase >/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase
sudo chmod 0600 /etc/swarmblock/passphrase
sudo ls -l /etc/swarmblock/passphrase
```

Erwartete Ausgabe: `-rw------- 1 swarmblock-master swarmblock-master ... /etc/swarmblock/passphrase`. Die Datei muss dem Benutzer des
Masters gehören und darf für Gruppe und andere nicht lesbar sein (Modus `600`). Jeden anderen Modus lehnt der Master ab.

#### 3.2.2 `master.toml`

Lege `/etc/swarmblock/master.toml` an. Ersetze `master.example.org` durch den Namen, über den die Clients den Master erreichen.

```sh
sudo tee /etc/swarmblock/master.toml >/dev/null <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock-master"
passphrase_file = "/etc/swarmblock/passphrase"
server_names = ["master.example.org"]
enroll_public_endpoint = "master.example.org:7444"
TOML
sudo chmod 0644 /etc/swarmblock/master.toml
sudo grep -c "" /etc/swarmblock/master.toml
```

Erwartete Ausgabe: `5`. Alle anderen Schlüssel bekommen ihre Standardwerte (3.3). Füge `admin_*`-Schlüssel in Kapitel 4 hinzu, wenn du die Admin-API willst.

#### 3.2.3 Initialisieren (einmalig)

`init` legt die CA, den Signierschlüssel und die Datenbank an. Es weigert sich, in einem initialisierten Datenverzeichnis erneut zu
laufen, weil eine zweite CA jedes ausgestellte Zertifikat verwaisen ließe. Führe es als Benutzer des Masters aus, damit die Dateien
den richtigen Besitzer bekommen. Der Unterbefehl kommt zuerst; ein Flag davor wird abgelehnt:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml
echo "exit=$?"
sudo ls /var/lib/swarmblock-master /var/lib/swarmblock-master/keys
```

Erwartete Ausgabe: `exit=0`. Die Auflistung zeigt `master.db` und das Verzeichnis `keys` mit `ca.key` und `signing.key`.

Ein zweiter Lauf muss fehlschlagen:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml; echo "exit=$?"
```

Erwartete Ausgabe: `swarmblock-master: master already initialised` und `exit=1`.

#### 3.2.4 Start

Installiere die gehärtete Unit aus dem Repository und starte sie:

```sh
cd <repository-path>
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/swarmblock-master.service
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master.service
systemctl is-active swarmblock-master.service
sudo ss -ltn | grep -E ':(7443|7444|9464)\s'
journalctl -u swarmblock-master.service -n 5 --no-pager
```

Erwartete Ausgabe:

- `active`
- drei `LISTEN`-Zeilen für `*:7443` und `*:7444` (alle Adressen, IPv4 und IPv6) und `127.0.0.1:9464`
- eine Log-Zeile `master running` mit `master=master-1`

Die Listener öffnen sich kurz nach dem Start. Fehlen sie bei der ersten Prüfung, wiederhole `ss` nach zwei Sekunden.

Ist der Zustand nicht `active`, lies `journalctl -u swarmblock-master.service -n 50 --no-pager` und gehe zu Kapitel 12.

Die Unit läuft als Benutzer `swarmblock-master` und liest `/etc/swarmblock/master.toml`. Die Unit hat außerdem eine Zeile
`LoadCredential` für die Passphrase. Sie wird nicht genutzt, weil `passphrase_file` in `master.toml` gesetzt ist.

### 3.3 Schlüssel der `master.toml`

Aus `internal/master/config.go`. Unbekannte Schlüssel werden abgelehnt. Dauern nehmen Go-Syntax (`10m`, `1h`) oder ganze Tage mit
`d` (`7d`).

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `master_id` | keiner, Pflicht | ID dieses Masters, `[a-z0-9-]`, 1 bis 64 Zeichen. |
| `data_dir` | keiner, Pflicht | Verzeichnis von `master.db` und der Schlüssel in `keys/`. |
| `passphrase_file` | leer | Datei mit der Keystore-Passphrase (Besitzer der Benutzer des Masters oder root, Modus 0600 oder strenger). Leer: das systemd-Credential `keystore-passphrase` in `$CREDENTIALS_DIRECTORY`. |
| `client_listen` | `0.0.0.0:7443` | Listener für Clients und Bouncer (gegenseitiges TLS). |
| `enroll_listen` | `0.0.0.0:7444` | Listener für die Registrierung (Server-TLS, einmalige Token). |
| `metrics_listen` | `127.0.0.1:9464` | Metriken, Klartext-HTTP `GET /metrics`. Außerhalb von Loopback ist `metrics_token_file` Pflicht. |
| `metrics_token_file` | leer | Bearer-Token für `/metrics`. Pflicht, wenn `metrics_listen` nicht Loopback ist. |
| `server_names` | `["localhost", "127.0.0.1"]` | Namen und Adressen im Server-Zertifikat. |
| `enroll_public_endpoint` | `localhost:7444` | `host:port` des Registrierungs-Listeners, so wie ihn die Clients erreichen. Er steht im Token. Sein Host muss in `server_names` stehen. |
| `admin_networks` | leer | CIDR-Präfixe, die nie gesperrt werden (eigene Netze des Masters). |
| `admin_listen` | leer (keine Admin-API) | Adresse der Admin-API. Auf Loopback ohne Zertifikat ist es Klartext-HTTP. Jede andere Adresse braucht `admin_cert_file` und `admin_key_file`, und die Quelle muss von `admin_allowed_networks` erlaubt sein. |
| `admin_cert_file`, `admin_key_file` | leer | Zertifikat und Schlüssel der Admin-API. Beide setzen oder keines. |
| `admin_panel_dir` | leer | Verzeichnis mit dem gebauten Webpanel, vom Admin-Listener ausgeliefert. |
| `admin_allowed_origins` | leer | Origins (`https://host:port`), die sich anmelden und schreiben dürfen. |
| `admin_allowed_networks` | leer | CIDR-Präfixe, die einen nicht-Loopback-`admin_listen` nutzen dürfen. |
| `admin_allowed_sources` | leer (Loopback und `admin_allowed_networks`) | CIDR-Präfixe der Adressen, die sich mit der Admin-API verbinden dürfen. |
| `admin_trusted_proxies` | leer | CIDR-Präfixe von Proxys, deren Header `X-Forwarded-For` zählt. |
| `operator_id` | leer | Betreibername in Peer-Angeboten (Kapitel 11). |
| `peer_listen`, `peer_endpoint` | leer | Föderations-Listener und seine Adresse, wie Peers ihn erreichen (Kapitel 11). |
| `cert_validity` | `7d` | Lebensdauer von Client- und Bouncer-Zertifikaten. Sie werden erneuert, wenn ein Drittel der Lebensdauer übrig ist. |
| `list_validity` | `1h` | `valid_until` signierter Sperrlisten und Kontrollrahmen. |
| `signal_window` | `10m` | Signale, deren `observed_at` weiter von jetzt entfernt ist, werden abgelehnt. |
| `dedup_window` | `1h` | Wie lange Signal-IDs eines Clients gegen Wiederholung gemerkt werden. |
| `dedup_capacity` | `10000` | Gemerkte Signal-IDs pro Client. Darüber hinaus werden Signale abgelehnt. |
| `max_admin_wide_ttl` | `7d` | Längste Lebensdauer einer administrativen Breitsperre (Sperre eines Präfixes, das breiter als eine Adresse ist). |
| `max_wide_blocks` | `100` | Erlaubte administrative Breitsperren. `0` erlaubt keine. |
| `log_keep` | `100000` | Gehaltene Änderungslog-Einträge pro Zone. |
| `max_concurrent_handshakes` | `16` | Gleichzeitige TLS-Handshakes pro Listener (1 bis 65536). |
| `max_connections` | `512` | Offene Verbindungen pro Listener. |
| `max_connections_per_ip` | `32` | Offene Verbindungen pro Adresse (IPv6: pro /64). Darf `max_connections` nicht überschreiten. |
| `max_streams_per_client` | `2` | Streams pro Client. Ein neuer Stream beendet den ältesten. |
| `max_streams_total` | `20000` | Streams insgesamt. Darüber bekommen neue Streams `429`. |
| `audit_retention` | `365d` | Wie lange Audit-Einträge gehalten werden. |

Block `[limits]`: Ratenlimits pro Client und pro Quelladresse, alle über null.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `signals_per_minute`, `signals_burst` | `120`, `30` | Signal-Uploads |
| `heartbeat_per_minute`, `heartbeat_burst` | `12`, `4` | Heartbeats |
| `stream_per_minute`, `stream_burst` | `12`, `4` | Öffnen von Sperrlisten-Streams |
| `renew_per_minute`, `renew_burst` | `6`, `3` | Zertifikatserneuerungen |
| `enroll_per_minute`, `enroll_burst` | `6`, `3` | Registrierungsversuche |

Block `[[known_services]]` (optional, Kapitel 9.4):

| Schlüssel | Bedeutung |
|---|---|
| `name` | `[a-z0-9-]`, eindeutig, höchstens 48 Zeichen |
| `scope` | `global` (die Einträge kommen in die Allowlist jeder Zone) oder `community` (schützt nur lokal) |
| `urls` | mindestens eine `https://`-Adresse einer Netzliste des Herstellers |

### 3.4 Master prüfen

| Prüfung | Befehl | Erwartet |
|---|---|---|
| läuft | `systemctl is-active swarmblock-master.service` (3.2) oder `docker compose ps` (3.1) | `active` oder `running` |
| Client-Listener | `sudo ss -ltn \| grep :7443` (systemd) | eine `LISTEN`-Zeile |
| Registrierungs-Listener | `sudo ss -ltn \| grep :7444` (systemd) | eine `LISTEN`-Zeile |
| Metriken | `curl -s http://127.0.0.1:9464/metrics \| grep -m 1 '^# HELP swarmblock_'` (systemd) | eine Zeile, die mit `# HELP swarmblock_` beginnt; Messwerte stehen erst nach dem ersten Ereignis darunter |

Die Docker-Variante veröffentlicht nur 7443 und 7444; Metriken bleiben im Container.

---

## 4. Administration

Die Admin-API läuft auf dem Master. `swarmblockctl` und das Webpanel nutzen sie. Installiere `swarmblockctl` zuerst auf dem Arbeitsplatz (2.1). Die Datenbank liegt nur auf dem Master, daher
wird das erste API-Token auf dem Master-Host mit dem eigenen Befehl des Masters erzeugt. Jede weitere Administration läuft über die API.

### 4.1 Erster API-Token (auf dem Master-Host)

Erzeuge ein Admin-Token mit 30 Tagen Gültigkeit. Der Befehl gibt das Token einmal aus. Kopiere es sofort.

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master api-token create --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h
echo "exit=$?"
```

Erwartete Ausgabe: eine Zeile, die mit `swbt1.` beginnt, dann `exit=0`. Nutze `/usr/local/bin/swarmblock-master`, wenn du das Binary
gebaut, aber nicht installiert hast (2.3). Bringe das Token auf den Arbeitsplatz, der `swarmblockctl` ausführt, und speichere es dort
mit Modus 0600:

```sh
install -d -m 0700 ~/.config/swarmblock
install -m 0600 /dev/null ~/.config/swarmblock/admin.token
# Datei im Editor öffnen, die eine Zeile mit swbt1. einfügen und speichern
```

Prüfe den Modus. `swarmblockctl` lehnt eine Token-Datei ab, die für Gruppe oder andere lesbar ist:

```sh
ls -l ~/.config/swarmblock/admin.token
```

Erwartete Ausgabe: `-rw------- ... admin.token`.

Das Token hat die Rolle `admin` und den Scope `master`. Es ist ein API-Token, kein Benutzer. Du kannst es später mit
`swarmblockctl api-token revoke <token-id>` widerrufen, nachdem der erste Panel-Benutzer existiert (4.4). Liste die Tokens mit
`swarmblockctl api-token list`.

Übertrage das Token nur über einen sicheren Kanal (zum Beispiel `scp` über eine SSH-Verbindung, der du vertraust). Füge es nie in
einen Chat, ein Ticket oder ein Log ein.

### 4.2 `ctl.toml` auf dem Arbeitsplatz

`swarmblockctl` liest standardmäßig `~/.config/swarmblock/ctl.toml`. Schlüssel: `url`, `ca` und `token_file`. Lege die Datei an:

```sh
cat > ~/.config/swarmblock/ctl.toml <<'TOML'
url = "https://master.example.org:8443"
token_file = "/home/<user>/.config/swarmblock/admin.token"
# ca = "/home/<user>/.config/swarmblock/admin.crt"   # nur, wenn das Zertifikat nicht von einer öffentlichen CA stammt
TOML
```

Ersetze `<user>` durch deinen Benutzernamen und die URL durch die Adresse des Admin-Listeners (4.3). Ohne Zertifikat (nur Loopback)
nutze `url = "http://127.0.0.1:8443"`. `url` muss für jede andere Adresse `https://` sein.

Prüfe die Verbindung:

```sh
swarmblockctl zone list; echo "exit=$?"
```

Erwartete Ausgabe: die Kopfzeile `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` (darunter Zonen, oder allein, wenn noch keine Zone
existiert) und `exit=0`.

Ohne die Datei des Arbeitsplatzes funktioniert dieselbe Prüfung mit Flags, hier mit dem Token aus 4.1 und dem Zertifikat des Admin-Listeners (4.3):

```sh
swarmblockctl --url https://master.example.org:8443 --ca ~/.config/swarmblock/admin.crt --token-file ~/.config/swarmblock/admin.token zone list
```

Nur bei `admin_listen` auf Loopback (`127.0.0.1:8443`, Klartext) ist die URL `http://127.0.0.1:8443`.

Die Flags sind `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` und `--yes`. Hilfe zu den Befehlen:

```sh
swarmblockctl --help
```

Die Hilfe listet jeden Befehl. Zerstörerische Befehle fragen nach. `--yes` überspringt die Frage; nutze es nur in getesteten Skripten.

### 4.3 Admin-Listener und Zertifikat

Die Admin-API hat drei Betriebsarten, in `master.toml` festgelegt:

| Betriebsart | Schlüssel | Einsatz |
|---|---|---|
| Loopback, Klartext-HTTP | `admin_listen = "127.0.0.1:8443"` | Administration auf dem Master-Host (4.1, 4.2) |
| HTTPS im Netz | `admin_listen` auf einer Adresse des Admin-Netzes, `admin_cert_file`, `admin_key_file`, `admin_allowed_networks` | Administration aus dem Admin-Netz, mit Zertifikat |
| im Master eingebautes Panel | wie HTTPS, plus `admin_panel_dir` und `admin_allowed_origins` | Webpanel mit gleichem Origin (4.5) |

Regeln, die der Master beim Start prüft:

- Ein nicht-Loopback-`admin_listen` muss eine Adresse **innerhalb** von `admin_allowed_networks` sein. `0.0.0.0` liegt in keinem
  Präfix; nimm daher die Adresse der Schnittstelle, zum Beispiel `10.10.0.5:8443`.
- Ein nicht-Loopback-`admin_listen` braucht `admin_cert_file` und `admin_key_file`. Klartext-HTTP ist nur auf Loopback erlaubt.
- `admin_cert_file` und `admin_key_file` werden gemeinsam oder gar nicht gesetzt.
- Die Quelladresse jeder Anfrage muss in `admin_allowed_sources` liegen, oder, wenn das leer ist, in Loopback oder `admin_allowed_networks`.

Das Zertifikat ist ein gewöhnliches Zertifikat für den Namen des Masters, zum Beispiel von deiner CA oder einer öffentlichen CA. Die
interne CA von swarmblock stellt ML-DSA-Zertifikate nur für Clients aus, und Browser akzeptieren sie nicht. Ein Test-Zertifikat
(nicht für den Produktivbetrieb) erzeugst du auf dem Master-Host:

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/swarmblock/admin.key -out /etc/swarmblock/admin.crt \
  -subj "/CN=master.example.org" -addext "subjectAltName=DNS:master.example.org"
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/admin.key
sudo chmod 0600 /etc/swarmblock/admin.key
sudo openssl x509 -in /etc/swarmblock/admin.crt -noout -subject -enddate
```

Erwartete Ausgabe: `subject=CN = master.example.org` und `notAfter=` ein Datum ein Jahr in der Zukunft. Kopiere `admin.crt` auf den
Arbeitsplatz und setze `ca` in `ctl.toml` darauf. Ein selbst signiertes Zertifikat wird nur über `ca` geprüft.

Die Admin-API ist ein externer Pfad (Browser): Sie bevorzugt den Schlüsselaustausch mit X25519MLKEM768, akzeptiert aber klassische Verbindungen und zählt sie in einer Metrik.
`swarmblockctl` bietet nur X25519MLKEM768 an und bricht ab, wenn der Server nicht darauf einsteigt. Prüfe mit einem erfolgreichen
`zone list` über `https://`.

Der Admin-Block der `master.toml` für die HTTPS-Variante (ersetze die Adressen):

```toml
admin_listen = "10.10.0.5:8443"
admin_cert_file = "/etc/swarmblock/admin.crt"
admin_key_file = "/etc/swarmblock/admin.key"
admin_allowed_networks = ["10.10.0.0/24"]
admin_allowed_origins = ["https://master.example.org:8443"]
```

Nach einer Änderung der `master.toml` starte den Master neu: `sudo systemctl restart swarmblock-master.service`. Prüfe dann:

```sh
sudo ss -ltn | grep ':8443'
swarmblockctl --url https://master.example.org:8443 zone list
```

Erwartete Ausgabe: eine `LISTEN`-Zeile für die Adresse, die du gesetzt hast, und die Zonentabelle.

### 4.4 Erster Panel-Benutzer und Zwei-Faktor-Code

Panel-Benutzer sind getrennt von API-Tokens. Jeder Benutzer hat ein Passwort und ein TOTP-Geheimnis. Jede Anmeldung braucht das
Passwort und einen sechsstelligen Code aus der Authenticator-App.

Bewahre das Passwort (mindestens 12 Zeichen) im Passwort-Manager auf: Es gibt keinen Befehl, der es zurücksetzt. Schreibe es in eine Datei, die nur du lesen kannst, und lege dann den Benutzer an:

```sh
install -m 0600 /dev/null ~/.config/swarmblock/password.txt
# Passwort in die Datei schreiben, dann:
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Erwartete Ausgabe: eine Zeile, die sagt, dass das TOTP-Geheimnis nur einmal angezeigt wird, der URI `otpauth://totp/...` und die
Zeile `totp_secret: <base32-Geheimnis>`. Füge das Geheimnis jetzt in eine Authenticator-App ein. Es wird nicht noch einmal angezeigt.

- Der Benutzername ist `[a-z0-9._-]`, 1 bis 64 Zeichen.
- Rollen und Scopes: Abschnitt 4.6.
- Geht das Authenticator-Gerät verloren, setzt ein Admin das Geheimnis zurück: `swarmblockctl user totp-reset alice`. Das neue
  Geheimnis wird einmal angezeigt.
- Einen Benutzer deaktivieren, ohne ihn zu löschen: `swarmblockctl user disable alice`. Mit `user enable` wieder aktivieren.

Prüfe die Anmeldung über die API (ersetze die Werte; der Code sind die sechs Ziffern aus der App). Die Antwort enthält den
Benutzernamen und die Rolle:

```sh
curl -s -X POST https://master.example.org:8443/api/v1/session/login \
  --cacert ~/.config/swarmblock/admin.crt \
  -H 'Origin: https://master.example.org:8443' \
  -H 'Content-Type: application/json' \
  -d '{"name":"alice","password":"<password>","totp_code":"<six digits>"}'
```

Erwartete Ausgabe: ein JSON-Objekt mit `"name":"alice"` und `"role":"admin"`. Entferne `--cacert`, wenn das Zertifikat von einer
öffentlichen CA stammt. Schreibende Anfragen brauchen den Header `Origin`; er muss in `admin_allowed_origins` stehen, sonst antwortet der Master mit `403`. Für die tägliche Arbeit nutze den Browser fürs Panel (4.5), nicht diesen Befehl.

Sobald der Benutzer funktioniert, widerrufe das Bootstrap-Token, damit nur noch persönliche Anmeldungen bleiben:

```sh
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` ist der Wert der Spalte `TOKEN-ID` in der Liste (ohne das Präfix `swbt1.`). Bestätige die Frage mit `y`.

### 4.5 Webpanel

Das Panel ist in beiden Varianten dieselbe Anwendung. Es braucht denselben Origin wie die API, weil der Master den Header `Origin`
jeder Schreibanfrage gegen `admin_allowed_origins` prüft.

**Variante A: im Master eingebaut (empfohlen).** Der Master liefert die Panel-Dateien aus `admin_panel_dir` auf dem Admin-Listener aus.
Nutze das Image-Variante `swarmblock-master:panel` (2.2) oder das systemd-Binary mit den Panel-Dateien in
`/usr/share/swarmblock/panel`. Füge in `master.toml` hinzu:

```toml
admin_panel_dir = "/usr/share/swarmblock/panel"
```

Öffne `https://master.example.org:8443/` im Browser und melde dich mit dem Benutzer aus 4.4 an. Der Browser muss dem Zertifikat
vertrauen (4.3). Die Auslieferung lässt sich ohne Browser prüfen:

```sh
curl -s --cacert ~/.config/swarmblock/admin.crt https://master.example.org:8443/ | grep -o '<title>[^<]*</title>'
```

Erwartete Ausgabe: `<title>swarmblock Webpanel</title>`.

**Variante B: statisches Panel hinter einem Reverse-Proxy mit TLS.** Das Image `swarmblock-panel` (nginx) liefert die statischen
Dateien auf Port 8080 auf Loopback aus. Ein TLS-Reverse-Proxy davor liefert das Panel aus und leitet `/api/v1` an den Admin-Listener
weiter. Das Compose-Profil startet es: `docker compose --profile nginx-panel up -d panel`. Das nginx-Image leitet die API nicht
selbst weiter. Das Proxy-Beispiel in `web/README.md` (Caddy und nginx) zeigt die Weiterleitung. In `master.toml`:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]               # die Adresse des Proxys
admin_allowed_origins = ["https://panel.example.org"] # genau der Origin, den der Browser sieht
```

Die Client-Adresse für das Audit-Log kommt nur dann aus `X-Forwarded-For`, wenn die Verbindung von einer Adresse in
`admin_trusted_proxies` kommt. Panel und API müssen im Browser denselben Origin haben; ein anderer Origin wird abgelehnt.


### 4.6 Rollen und Scopes

Jeder Benutzer und jedes API-Token hat eine Rolle und einen Scope.

| Rolle | darf |
|---|---|
| `viewer` | Zonen, Clients, Entscheidungen, Statistiken, Master-Dry-Run-Status, bekannte Dienste, Health und die eigene Sitzung lesen |
| `operator` | wie viewer, und in der Zone: freigeben, sperren, Entsperren, entfernen und Dry-Run der Clients setzen (`client`-Befehle), Registrierungs-Tokens erzeugen, Adressen sperren und freigeben, Entscheidungen entfernen, Zonen-Allowlist lesen und ändern, Policy lesen |
| `admin` | wie operator, und: Zonen anlegen, Policies ändern, Zonen- und Master-Dry-Run schalten, Client-Dry-Run schalten, globale Allowlist ändern, bekannte Dienste bestätigen, Benutzer, API-Tokens, Audit-Log, Start-Trust eines Clients bei der Freigabe setzen |

Der Scope begrenzt die Rolle:

- `master`: alle Zonen und die Master-weiten Funktionen (Benutzer, Tokens, Audit-Log, globale Allowlist, Master-Dry-Run)
- `zone:<id>`: nur diese Zone; Master-weite Funktionen werden abgelehnt

Lege einen Zonen-Operator an, zum Beispiel für ein Team, das nur eine Zone verwaltet:

```sh
swarmblockctl user create --name bob --role operator --scope zone:default --password-file ~/.config/swarmblock/password.txt
```

Nutze dasselbe Passwort-Datei-Verfahren wie in 4.4. Das Entfernen eines Benutzers beendet seine Sitzungen. Das Deaktivieren auch.

---

## 5. Zone, Policy und Enrollment-Token

Eine Zone ist eine Gruppe von Clients, die gemeinsam abstimmen. Clients in einer Zone sehen dieselben Sperren. Nutze eine Zone pro
Sicherheitsbereich. Die Zonen-ID ist `[a-z0-9-]`; `master` und `global` sind reserviert.

### 5.1 Zone anlegen

```sh
swarmblockctl zone create default
swarmblockctl zone list
```

Erwartete Ausgabe des ersten Befehls: `zone 'default' created`. Die Liste zeigt die Zone mit `DRY-RUN false` und `VERSION 0`. Eine
Zone wird mit der Standard-Policy angelegt. Um mit einer eigenen Policy zu starten, gib eine Datei an:
`swarmblockctl zone create default --policy policy.json`.

### 5.2 Die Standard-Policy

Lies die Policy einer Zone als JSON:

```sh
swarmblockctl zone policy get default
```

Erwartete Ausgabe: ein JSON-Objekt. Die Werte, die entscheiden, wann eine Sperre entsteht, sind:

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `t_local` | `3` | Punktzahl, die eine Sperre braucht |
| `k_tiers` | `[{min_clients 0, k 1}, {5, 2}, {20, 3}]` | Anzahl verschiedener Clients, die die Adresse melden müssen (`k`), abhängig von der Zahl aktiver Clients |
| `k_hysteresis` | `2` | `k` fällt nur zurück, wenn die Client-Zahl so weit unter eine Stufe sinkt |
| `window_secs` | `3600` | Beobachtungen, die älter sind, zählen nicht |
| `min_span_secs` | `300` | Die erste und die letzte Beobachtung einer Adresse müssen so weit auseinander liegen |
| `per_client_cap` | `2` | Der höchste Betrag, den ein Client zur Punktzahl beitragen kann |
| `dedup_bucket_secs`, `max_count_per_bucket` | `300`, `3` | Ein Client zählt höchstens 3 Ereignisse pro Adresse, Szenario und 5-Minuten-Intervall |
| `scenarios` | die acht Szenarien des Standardpakets, Gewicht 1 (Tabelle in 7.2) | Gewicht und Abklingen jedes Szenarios |
| `trust.initial_trust` | `0.1` | Vertrauen eines neuen Clients |
| `max_trust` | `0.9` | höchstes Vertrauen, das ein Client erreichen kann |
| `new_client_trust_threshold` | `0.3` | mindestens ein Client muss dieses Vertrauen haben |
| `allow_single_client` | `false` | Sperren mit einem Client sind erlaubt, wenn `true` (5.3) |

Szenario-Namen müssen in der Policy existieren. Ein Signal mit einem Szenario-Namen, den die Policy nicht kennt, wird abgelehnt.
Die Szenario-Namen des Standardpakets (Kapitel 7) und die Namen der Policy müssen übereinstimmen; die Standard-Policy kennt alle acht Namen des Standardpakets (Tabelle in 7.2).

**Wann entsteht eine Sperre?** Der Master sperrt eine Adresse, wenn alle vier Bedingungen erfüllt sind:

1. Die Punktzahl der Adresse ist mindestens `t_local` (3).
2. Mindestens `k` verschiedene Clients haben sie gesehen. `k` ist 1 bei weniger als 5 aktiven Clients, 2 bei 5 bis 19 und 3 bei
   20 oder mehr.
3. Die erste und die letzte Beobachtung der Adresse liegen mindestens 300 Sekunden auseinander.
4. Mindestens ein Client, der sie gemeldet hat, hat ein Vertrauen von mindestens 0,3.

Die Punktzahl ist die Summe über die Clients von `min(Ereignisse, per_client_cap) × Vertrauen`. Die Ereignisse eines Clients zählen
höchstens 3 pro 5 Minuten und Szenario und klingen mit der Halbwertszeit des Szenarios ab. Mit den Standardwerten gilt:

- Ein Client kann höchstens `2 × 0,9 = 1,8` beitragen. **Ein einzelner Client erreicht mit der Standard-Policy nie 3.**
- Zwei Clients mit Vertrauen 0,9, die beide die Adresse melden, erreichen `3,6`, und die Sperre entsteht nach 5 Minuten Beobachtung.
- Clients, die mit dem Anfangsvertrauen 0,1 starten, tragen nur je `0,2` bei. Ihr Vertrauen steigt nur langsam durch Bestätigungen.
  Eine neue Zone sperrt daher lange nicht, außer du gibst die Clients bei der Freigabe mit höherem Startvertrauen frei.

Setze das Startvertrauen jedes Clients bei der Freigabe (5.4), zum Beispiel `--trust 0.9`.

### 5.3 Ein Client: `allow_single_client`

Eine Zone mit einem Client sperrt nur, wenn die Policy es erlaubt. Die Prüfung der Policy lehnt `allow_single_client: true` ab, außer ein
Client kann `t_local` allein erreichen: `max_trust × per_client_cap` muss mindestens `t_local` sein. Mit dem Standard-Cap 2 schlägt die
Prüfung mit der Meldung `max_trust * per_client_cap (1.8) must reach t_local (3)` fehl. 

Ändere die Policy in drei Schritten: lesen, zwei Schlüssel ändern, setzen. Die sed-Befehle ändern die Standardwerte auf die Werte für
einen Client:

```sh
swarmblockctl zone policy get default > policy.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' policy.json > policy-single.json
swarmblockctl zone policy set default policy-single.json
```

Erwartete Ausgabe: `policy of zone 'default' set` (nachdem du die Frage mit `y` bestätigt oder `--yes` angegeben hast). Mit Cap 4 kann
ein Client `0,9 × 4 = 3,6` erreichen. Die Adresse muss trotzdem 5 Minuten lang beobachtet werden (Bedingung 3), daher braucht ein
Client mindestens zwei Ausbrüche von Ereignissen im Abstand von 5 Minuten. Kapitel 8 tut genau das.

Behalte die Ein-Client-Policy nur, solange du einen Client hast. Stelle die Standard-Policy wieder her, sobald der zweite Client
freigegeben ist: `swarmblockctl zone policy set default policy.json` mit der ursprünglichen Datei.

Prüfe, dass die Policy gespeichert ist:

```sh
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap)"'
```

Erwartete Ausgabe: die beiden Zeilen mit den Werten, die du gesetzt hast.

### 5.4 Enrollment-Token und Freigabe

Ein Client braucht ein einmaliges Token, um sich zu registrieren. Ein Operator erzeugt es für eine Zone. Die Zone muss vorher existieren (5.1).

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Erwartete Ausgabe: eine Zeile `token is valid once; transfer it to the host out-of-band`, danach eine Zeile, die mit `swbe1.`
beginnt. Kopiere nur die Zeile `swbe1.`. Nutze `--kind bouncer` für einen Remote-Bouncer (Kapitel 10). `--ttl` beträgt höchstens
sieben Tage (`15m`, `1h`, `7d`).

- Das Token ist einmal gültig und bis zum Ablauf seiner Zeit.
- Das Token enthält den `enroll_public_endpoint` des Masters, die Zone und die Art. Clients prüfen das Server-Zertifikat gegen den
  Host dieses Endpunkts.
- Übertrage es außerhalb des Systems: sichere Kopie, Passwort-Manager oder verschlüsselte Nachricht. Nie in Ticket oder Chat.
- Speichere es auf dem Client in einer Datei mit Modus 0600 und lösche sie nach der Registrierung (6.3).

Ein Client, der sich registriert, ist **ausstehend**, bis ein Operator ihn freigibt. Die Freigabe ist die Entscheidung, dem Client zu vertrauen:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Erwartete Ausgabe: die Liste zeigt den Client mit `STATUS pending`. Nach der Freigabe gibt der Befehl `client '<id>'
approved` mit den Anzahlen der Sperren aus. `--trust` ist eine Admin-Aktion; der Wert muss über 0 und höchstens `max_trust` (standardmäßig
0,9) liegen. Ohne `--trust` startet der Client mit dem `initial_trust` der Zone (0,1).

Die Client-ID ist die erste Spalte von `client list`. Die Option `--expect-address` lehnt die Freigabe ab, wenn der Client von einer
anderen Adresse kommt als der, die du geprüft hast.

---

## 6. Client

Ein Client-Host führt zwei Dienste aus und, wenn er Docker-Logs liest, einen dritten:

- `swarmblock-client.service`: der Daemon. Er liest die Log-Quellen, erkennt Angriffe mit den Szenarien, sendet Signale an den
  Master und empfängt die signierten Sperrlisten.
- `swarmblock-enforcer.service`: der Enforcer. Er läuft als eigener Benutzer mit nur der Fähigkeit `CAP_NET_ADMIN` und setzt die
  Sperrliste mit nftables um. Der Daemon startet nur zusammen mit ihm.
- `swarmblock-docker-reader.service`: liest Docker-Container-Logs für den Daemon. Nur mit der Docker-Quelle (6.7).

Führe alle Befehle dieses Kapitels auf dem Client-Host als root (oder mit `sudo`) aus.

### 6.1 Installation prüfen

Kapitel 2.1 hat das Paket installiert. Prüfe die Benutzer, die Units und das nftables-Binary:

```sh
id swarmblock-enforcer
systemctl cat swarmblock-client.service | head -3
nft --version
```

Erwartete Ausgabe: der Enforcer-Benutzer mit `groups=` einschließlich `swarmblock`; die ersten Zeilen der Unit-Datei, die mit
`# /lib/systemd/system/swarmblock-client.service` beginnen; und eine Versionszeile wie `nftables v1.0.9 (...)`.

Fehlt `nft`, installiere das Paket `nftables` mit deinem Paketmanager. Das Paket empfiehlt es, daher ist es normalerweise vorhanden.

### 6.2 `client.toml`

Lege `/etc/swarmblock/client.toml` an. Ersetze `master.example.org` durch den Namen des Masters (derselbe Name wie in seinen
`server_names`). `allowlist` nennt die Netze, die dieser Client nie sperren soll (eigene Netze, Management-Netz). Die minimale Datei
unten startet einen Client, der das SSH-Log liest.

```sh
sudo tee /etc/swarmblock/client.toml >/dev/null <<'TOML'
state_dir = "/var/lib/swarmblock"
service_user = "swarmblock"
allowlist = ["192.0.2.0/24"]

[master]
url = "https://master.example.org:7443"
addr = "master.example.org:7443"

[sources]
journald_units = ["ssh.service"]
TOML
sudo chmod 0644 /etc/swarmblock/client.toml
sudo grep -c "" /etc/swarmblock/client.toml
```

Erwartete Ausgabe: `10`. Ersetze `192.0.2.0/24` durch deine eigenen Netze, oder entferne die Zeile; der Schlüssel darf auch fehlen.

- `url` ist nur `https://host[:port]`. Sein Host ist der TLS-Servername, den das Master-Zertifikat enthalten muss. `addr` ist das
  `host:port`, mit dem sich der Client verbindet. Beide können sich unterscheiden, zum Beispiel wenn der Name auf eine andere Adresse
  auflöst.
- `journald_units` nennt die systemd-Units. Schreibe sie mit `.service` wie im Beispiel. Die Quellen-ID ist die Unit ohne
  `.service`, was zu den Szenarien passt (`journald:ssh`). Auf Debian und Ubuntu heißt der SSH-Dienst `ssh.service`, auf Rocky, Alma und RHEL `sshd.service`.
- Ohne Quelle erkennt der Daemon nichts. Füge die Quellen hinzu, die du brauchst (6.7 listet alle).

Schlüssel der `client.toml` (aus `internal/client/config.go`). Unbekannte Schlüssel werden abgelehnt. Für weggelassene Schlüssel gelten die Standardwerte.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `state_dir` | keiner, Pflicht | Zustandsdatenbank `state.db` und Schlüssel (`keys/`). Die Unit legt es als `/var/lib/swarmblock` an. |
| `service_user` | `swarmblock` | Benutzer, der den Daemon ausführt. Die Registrierung als root übergibt den Zustand an diesen Benutzer. |
| `master_key_file` | `/etc/swarmblock/master.pub` | Angehepteter öffentlicher Schlüssel des Masters. Wird bei der Registrierung geschrieben (6.3). |
| `enforcer_socket` | `/run/swarmblock/enforcer.sock` | Socket des Enforcers. Muss absolut sein. |
| `scenario_package` | leer | Lokales signiertes Paket (7.5). Ist es gesetzt, wird das Paket vom Master (7.4) ignoriert. |
| `allowlist` | leer | CIDR-Präfixe, die die Erkennung nie sperrt. |
| `trusted_proxies` | leer | CIDR-Präfixe, deren Header `X-Forwarded-For` die Erkennung liest. |
| `batch_interval_secs` | `2` | Signale werden gebündelt gesendet; 1 bis 5 Sekunden. |
| `batch_max` | `100` | Signale pro Bündel; 1 bis 500. |
| `[master] url` | keiner, Pflicht | `https://host[:port]`, ohne Pfad, ohne Benutzername. |
| `[master] addr` | keiner, Pflicht | `host:port`, das angewählt wird. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Wartezeit beim Wiederverbinden. |
| `[master] heartbeat_interval_secs` | `30` | Heartbeat zum Master. |
| `[master] renew_remaining_fraction` | `0.3333` | Zertifikatserneuerung, wenn dieser Anteil der Lebensdauer übrig ist. Zwischen 0 und 1. |
| `[sources] files` | leer | Absolute Pfade der zu lesenden Logdateien (6.7). |
| `[sources] journald_units` | leer | systemd-Units, die über `journalctl` gelesen werden. |
| `[sources] journalctl_path` | `/usr/bin/journalctl` | Pfad von `journalctl`. Absolut. |
| `[sources.syslog]` | aus | Syslog-Empfänger über TCP, optional TLS (6.7). |
| `[sources.docker]` | aus | Docker-Container über den Leser (6.7). |
| `[sources.kubernetes]` | aus | Pod-Logs vom Knoten (6.7). |
| `[immediate] ttl_secs` | `3600` | Lebensdauer einer sofortigen Sperre, die der Daemon selbst startet. |
| `[immediate] limit` | `3` | Erlaubte sofortige Sperren pro Zeitraum. |
| `[immediate] period_secs` | `3600` | Zeitraum des Limits für sofortige Sperren. |

### 6.3 Registrierung

Die Registrierung nutzt ein Token vom Master (5.4). Die Zone muss vorher existieren (5.1). Schreibe das Token in eine Datei, die nur root lesen kann, dann registriere. Als root führt der Befehl die Registrierung als Dienstbenutzer aus und installiert den Master-Schlüssel selbst:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# Datei im Editor öffnen, die eine Zeile mit swbe1. einfügen und speichern
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
echo "exit=$?"
sudo rm -f /etc/swarmblock/enroll.token
```

Erwartete Ausgabe: `enrolled as client <client-id> in zone default; master key installed as /etc/swarmblock/master.pub;
waiting for approval by an administrator` und `exit=0`. Notiere die `<client-id>`; du brauchst sie für den Enforcer (6.4) und für
die Freigabe (5.4).

Prüfe die Schlüsseldatei und den Zustand:

```sh
sudo ls -l /etc/swarmblock/master.pub
sudo ls -ld /var/lib/swarmblock /var/lib/swarmblock/keys
```

Erwartete Ausgabe: `master.pub` mit Modus `-rw-r--r--` und Besitzer `root`. Beide Verzeichnisse gehören `swarmblock`, Modus
`drwx------`. **Hat `master.pub` den Modus `600`, kann der Enforcer es nicht lesen.** Das passiert bei einer restriktiven umask deiner
Shell. Behebe es mit `sudo chmod 0644 /etc/swarmblock/master.pub`.

Wird das Token abgelehnt, ist es bereits benutzt, abgelaufen oder stammt von einem anderen Master. Erzeuge ein neues Token (5.4)
und wiederhole diesen Schritt.

Der Client wartet anschließend auf die Freigabe. Bis dahin meldet der Master `401`, und der Daemon protokolliert es (6.6).

Ohne root läuft die Registrierung als aktueller Benutzer. Dann muss root den Master-Schlüssel mit dem Befehl installieren, den das
Werkzeug ausgibt: `sudo install -m 0644 <pfad> /etc/swarmblock/master.pub`. Bevorzuge die Variante mit root.

### 6.4 Enforcer `enforcer.toml`

Lege `/etc/swarmblock/enforcer.toml` an. Der Enforcer prüft, dass die Datei root oder seinem eigenen Benutzer gehört und nicht von
Gruppe oder anderen beschreibbar ist. Die Werte sind: Zone und Client-ID aus der Registrierung, die IP-Adresse des Masters (nie
gesperrt) und die UID des Dienstbenutzers.

```sh
SWB_UID=$(id -u swarmblock); echo "uid=$SWB_UID"
sudo tee /etc/swarmblock/enforcer.toml >/dev/null <<TOML
zone_id = "default"
client_id = "<client-id>"
master_public_key_file = "/etc/swarmblock/master.pub"
master_endpoints = ["<master-ip>"]
allowlist = ["192.0.2.0/24"]
backend = "nftables"
dry_run = true

[ipc]
peer_uid = $SWB_UID
TOML
sudo chmod 0644 /etc/swarmblock/enforcer.toml
```

Ersetze die Platzhalter, bevor du den Block ausführst:

- `<client-id>`: die ID aus der Registrierung (6.3).
- `<master-ip>`: die IP-Adresse des Masters als IP-Literal. Hostnamen werden abgelehnt, weil der Enforcer kein DNS hat. Diese Adresse
  wird nie gesperrt.
- `192.0.2.0/24`: deine eigenen Netze (wie in `client.toml`, oder die Zeile entfernen).

Prüfe:

```sh
sudo grep -E '^(zone_id|client_id|peer_uid|dry_run)' /etc/swarmblock/enforcer.toml
```

Erwartete Ausgabe: vier Zeilen mit deinen Werten; `dry_run = true` und die numerische `peer_uid`.

Schlüssel der `enforcer.toml` (aus `internal/enforce/config.go`). Unbekannte Schlüssel werden abgelehnt.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `zone_id` | keiner, Pflicht | Zone des Clients. |
| `client_id` | keiner, Pflicht | Client-ID aus der Registrierung. |
| `master_public_key_file` | keiner, Pflicht | Angehefteter Schlüssel des Masters (Besitzer root, `0644`). |
| `master_endpoints` | keiner, Pflicht | IP-Literale der Master. Sie bilden die Nie-sperren-Menge. |
| `allowlist` | leer | CIDR-Präfixe, die nie gesperrt werden. |
| `backend` | `nftables` | `nftables` (Standard), `iptables` oder `ufw` (experimentell). |
| `dry_run` | `false` im Code; `true` im Beispiel | Lokaler Dry-Run: die Liste wird berechnet und protokolliert, aber keine Firewall-Regel geschrieben. |
| `dry_run_max_secs` | nicht gesetzt | Optionale Obergrenze eines Dry-Runs in Sekunden. |
| `dry_run_alarm_interval_secs` | `300` | Wie oft der Dry-Run-Alarm wiederholt wird. |
| `master_silence_secs` | `300` | Ohne gültigen Kontrollrahmen so lange, fällt der Enforcer auf seinen Fail-Safe zurück. |
| `tick_secs` | `5` | Arbeitsintervall des Enforcers. |
| `protect_refresh_secs` | `60` | Auffrischung der geschützten Adressen. |
| `state_dir` | `/var/lib/swarmblock-enforcer` | Sperren und Rollback-Schutz: `blocklist-state.json` und `blocklist-state.json.entries`. |
| `[ipc] socket_path` | `/run/swarmblock/enforcer.sock` | Socket für den Daemon. |
| `[ipc] peer_uid` | keiner, Pflicht | UID des Benutzers des Daemons (`id -u swarmblock`). Nur diese UID darf das Socket nutzen. |
| `[ipc] max_frame_bytes` | Listen-Limit plus 1 MiB | Größte Nachricht auf dem Socket. |
| `[limits] max_set_entries` | `100000` | Einträge in der Sperrmenge. |
| `[limits] max_parts` | `4096` | Teilpräfixe, die das Zerschneiden einer Sperre erzeugt. |
| `[limits] max_wide_blocks` | `16` | Administrative Breitsperren, die der Enforcer durchsetzt. |
| `[immediate] max_ttl_secs` | `3600` | Längste Lebensdauer einer sofortigen Sperre. |
| `[immediate] rate_limit`, `rate_period_secs` | `20`, `60` | Sofortige Sperren pro Zeitraum. |
| `[immediate] max_active` | `1000` | Gleichzeitig aktive sofortige Sperren. |
| `[binaries]` | `/usr/sbin/nft`, `ipset`, `iptables`, `ip6tables`, `ufw` | Absolute Pfade der Werkzeuge. |

Die Tabelle des Enforcers in nftables ist `inet swarmblock` mit den Mengen `blocklist_v4` und `blocklist_v6`. Kapitel 8 nutzt sie.

### 6.5 Szenario-Paket auf dem Client

Der Daemon erkennt Angriffe erst mit einem signierten Szenario-Paket. Den Normalfall liefert der Master: Sobald du das Paket mit `swarmblockctl scenario set` verteilst (7.4), bekommt jeder Client es über den Stream und speichert es in `/var/lib/swarmblock`. Bis dahin läuft der Daemon ohne Paket und wartet. Auf dem Client musst du nichts kopieren.

Nur für den Betrieb ohne Master-Verteilung setzt du `scenario_package` in `client.toml` und legst das Paket dort ab (7.5). Auf einem Client mit `scenario_package` ist die Master-Verteilung abgeschaltet.

Prüfe nach der Verteilung (7.4) im Journal:

```sh
sudo journalctl -u swarmblock-client.service --no-pager | grep 'received scenarios' | tail -1
```

Erwartete Ausgabe: eine Zeile `received scenarios count=8 version=<N>`, mit der Version aus `swarmblockctl scenario show`.

### 6.6 Dienste starten

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service
sudo systemctl enable --now swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Erwartete Ausgabe: zwei Zeilen, `active` und `active`. Hält der Daemon an, lies das Journal:
`journalctl -u swarmblock-client.service -n 30 --no-pager`.

Ein wartender Client meldet im Journal HTTP `401` vom Master. Das ist erwartet, bis du ihn freigibst (5.4). Der Zustand des
Enforcers ist mit dem Status-Befehl abfragbar; er braucht das Socket des Enforcers und läuft als Dienstbenutzer:

```sh
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Erwartete Ausgabe: der Zustand des Enforcers. Ohne laufenden Enforcer meldet der Befehl `cannot reach the enforcer at
/run/swarmblock/enforcer.sock`.

Gib den Client frei, falls du es noch nicht getan hast (5.4):

```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Nach der Freigabe empfängt der Daemon die Sperrliste. Mit `dry_run = true` schreibt der Enforcer keine Regel. Fahre mit Kapitel 8
fort, um den Pfad zu testen, und mit Kapitel 9.2 für die Alarme.

### 6.7 Log-Quellen

Jede Quelle nennt, was sie liest. Das Szenario benennt die Quelle mit derselben ID (`file:<pfad>`, `journald:<unit>`,
`syslog:<programm>`, `docker:<name>`, `k8s:<name>`). Ein Szenario sieht nur die Zeilen einer Quelle, die in seiner Liste `sources`
steht. Wähle die Quellen, die zu den Szenarien in deinem Paket passen.

Der Daemon liest eine Logdatei **vom Ende**. Zeilen, die vor dem Start geschrieben wurden, werden nicht ausgewertet. Neue Zeilen
werden nach dem Start gelesen.

**Dateien.** Absolute Pfade. Der Dienstbenutzer muss die Datei lesen können: die Unit hat die Zusatzgruppen `systemd-journal` und
`adm`, die auf Debian und Ubuntu das Lesen von `/var/log/auth.log` erlauben.

```toml
[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]
```

**journald.** systemd-Units. Der Daemon liest über `journalctl` (`journalctl_path`). Zeilen, die `logger` schreibt, gehören zu keiner Unit und erscheinen hier nicht; für Tests nimm echte Log-Zeilen oder die Quelle `syslog`.

```toml
[sources]
journald_units = ["ssh.service", "postfix.service"]
```

**Syslog.** Ein TCP-Empfänger für entfernte Hosts, optional mit TLS. `allowed_senders` darf nicht leer sein. Setze Zertifikat und
Schlüssel gemeinsam oder keines. `tls_client_ca_file` braucht TLS. `tls_pq_only = true` lehnt klassische TLS-Verbindungen ab.

```toml
[sources.syslog]
listen = "0.0.0.0:6514"
allowed_senders = ["198.51.100.10"]
tls_cert_file = "/etc/swarmblock/syslog.crt"
tls_key_file = "/etc/swarmblock/syslog.key"
tls_client_ca_file = "/etc/swarmblock/senders-ca.pem"
tls_pq_only = true
```

Öffne den Port nur für die Absender. `198.51.100.10` ist ein Beispiel.

**Docker.** Braucht die Gruppe `docker` auf dem Host und die Unit `swarmblock-docker-reader.service`. Aktiviere sie, wenn die
Client-Konfiguration vollständig ist:

```toml
[sources.docker]
docker_socket = "/var/run/docker.sock"
reader_socket = "/run/swarmblock-docker/reader.sock"
reader_user = "swarmblock-docker"
max_line_age_secs = 600
max_lines_per_sec_per_container = 500

[[sources.docker.containers]]
name = "nginx"
source_name = "nginx"

[[sources.docker.containers]]
label = "app=api"
source_name = "api"
```

Jeder Container-Eintrag nennt genau einen Container (`name`) oder wählt Container über `label = "schlüssel=wert"` aus. Ein Label-Eintrag
braucht einen `source_name`. Die Szenarioquelle ist `docker:<source_name>`. Aktiviere den Leser:

```sh
sudo systemctl enable --now swarmblock-docker-reader.service
systemctl is-active swarmblock-docker-reader.service
```

Erwartete Ausgabe: `active`. Der Leser schlägt mit dem Status `216/GROUP` fehl, wenn Docker nicht installiert ist.

**Kubernetes.** Liest die Pod-Logdateien des Knotens (das CRI-Logverzeichnis). Selektoren nennen einen Namespace, einen Pod (ein Präfix
endet mit `*`) und einen Container.

```toml
[sources.kubernetes]
base_path = "/var/log/pods"
max_files_per_selector = 64
max_line_age_secs = 600

[[sources.kubernetes.pods]]
namespace = "prod"
pod = "web-*"
container = "nginx"
source_name = "web"
```

Die Szenarioquelle ist `k8s:<source_name>`. Der Daemon braucht Leserechte auf `/var/log/pods`. Prüfe den Pfad auf deinem Knoten,
bevor du diese Quelle nutzt; die Tests decken den Parser ab, keinen laufenden Cluster.

Nach jeder Änderung der `client.toml` starte den Daemon neu: `sudo systemctl restart swarmblock-client.service`, dann prüfe mit
`systemctl is-active swarmblock-client.service`.

---

## 7. Szenarien

Ein Szenario beschreibt eine Art Angriff: welche Logzeilen ihn zeigen, welche Adresse sie nennen und wie oft er geschehen muss.
Clients erkennen mit den Szenarien. Der Master bewertet die Erkennungen mit den Gewichten der Zonen-Policy (5.2). Beide müssen
dieselben Namen nutzen.

Die Standardszenarien stehen in `scenarios/default.toml` im Repository. Szenarien werden als **signiertes Paket** ausgeliefert:
der Master signiert die Quelle mit seinem Signierschlüssel, und jeder Client prüft die Signatur, bevor er das Paket nutzt.
Unsignierte oder veränderte Pakete werden abgelehnt.

### 7.1 Paket signieren und prüfen (auf dem Master-Host)

Der Signierbefehl liest die Master-Konfiguration (für den Schlüssel) und läuft als Benutzer des Masters `swarmblock-master`. Die
Quelldatei muss root oder dem Dienstbenutzer gehören, weil das Werkzeug sie nach derselben Regel liest wie die anderen Dateien des
Masters. Kopiere die Standardquelle daher zuerst an einen root-eigenen Ort:

```sh
cd <repository-path>
sudo install -m 0644 scenarios/default.toml /etc/swarmblock/scenarios.toml
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario sign \
  -config /etc/swarmblock/master.toml -in /etc/swarmblock/scenarios.toml -out /var/lib/swarmblock-master/scenarios.pkg
echo "exit=$?"
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario verify \
  -config /etc/swarmblock/master.toml -in /var/lib/swarmblock-master/scenarios.pkg
echo "exit=$?"
```

Erwartete Ausgabe: `exit=0` nach dem Signieren und `ok: version <Zahl>, 8 scenarios` gefolgt von `exit=0`. Die Version ist die
Unix-Zeit des Signierens, daher ist jedes neue Signieren neuer als das letzte. `scenario sign` nimmt `-version N` nur, wenn du eine feste
Nummer brauchst; N muss höher sein als die Version in der Ausgabedatei, falls sie existiert.

Die signierte Datei ist öffentlich. Ihr Modus ist `0644`. Sie enthält kein Geheimnis.

Hosts, die das Signierwerkzeug mit `sign` ausführen, brauchen die Master-Konfiguration und die Passphrase, weil der Signierschlüssel im
Keystore liegt. Ein Client-Host signiert nie.

### 7.2 Szenario-Namen und Gewichte der Standard-Policy

Die Standard-Policy kennt alle Namen des Standardpakets. Ein Signal mit einem Szenario-Namen, den die Policy nicht kennt, wird abgelehnt (Grund `unknown`). Gewicht und Halbwertszeit stehen in `swarmblockctl zone policy get default`:

| Szenario | Gewicht | Halbwertszeit | Sperr-Scope |
|---|---|---|---|
| `ssh-failed-password` | 1 | 3600 s | `single` |
| `ssh-invalid-user` | 1 | 3600 s | `single` |
| `ssh-preauth-scan` | 1 | 3600 s | `single` |
| `http-auth-failure` | 1 | 3600 s | `single` |
| `http-auth-flood` | 1 | 3600 s | `single` |
| `http-scanner` | 1 | 3600 s | `single` |
| `postfix-sasl-failure` | 1 | 3600 s | `single` |
| `dovecot-auth-failure` | 1 | 3600 s | `single` |

Die Policy enthält außerdem `http-exploit` (Gewicht 2, Halbwertszeit 7200 s, Scope `slash64`) und `ssh-bruteforce` (Gewicht 1, Halbwertszeit 3600 s, Scope `single`). Kapitel 8 nutzt diese beiden Namen für seine Test-Szenarien.

### 7.3 Eigenes Szenario schreiben

Lege eine Quelldatei mit `[[scenario]]`-Tabellen an. In der Quelle sind nur diese Tabellen erlaubt. `version` und `issued_at` setzt der
Signierbefehl; eine Quelle, die sie enthält, wird abgelehnt. Die Felder (aus `internal/scenario/scenario.go`):

| Feld | Pflicht | Bedeutung |
|---|---|---|
| `name` | ja | `[a-z0-9-]`, eindeutig im Paket. **Es muss ein Szenario der Zonen-Policy sein** (7.2). |
| `description` | ja | kurzer Text, bis 256 Zeichen |
| `sources` | ja | die Quellen des Szenarios, zum Beispiel `file:/var/log/auth.log`, `journald:sshd`, `syslog:<programm>`, `docker:<name>`, `k8s:<name>` |
| `patterns` | ja | reguläre Ausdrücke, jeweils mit `^` und `$` verankert; die Adresse steht in der benannten Gruppe `ip` |
| `ip_field_trust` | ja | `structured` (die Adresse steht in einer festen Spalte) oder `free_text` |
| `requires_tcp_handshake` | ja | `true` für Dienste, die nur nach einem TCP-Handshake loggen |
| `protocol` | ja | kurzer Protokollname, `[a-z0-9-]` |
| `threshold` | ja | Anzahl Ereignisse, die eine Erkennung ergeben, 1 bis 10000 |
| `window_secs` | ja | Zeitfenster für den Schwellenwert, 1 bis 86400 |
| `severity` | ja | 0 bis 10 |
| `transport` | nein | `tcp` (Standard); `udp` wird abgelehnt |
| `xff`, `distinct_users`, `distinct_paths`, `unambiguous`, `ipv6_scope` | nein | siehe `scenarios/README.md` |

Die Muster nutzen die Gruppe `ip` nur für die Adresse. Die Referenz ist `scenarios/README.md`.

### 7.4 Paket auf die Clients bringen

Der Master verteilt das Paket an alle Clients: `swarmblockctl scenario set` nimmt eine TOML-Quelle (7.3), der Master signiert sie mit einer neuen Version (der Unix-Zeit) und sendet sie über den Stream an die Clients. Der Befehl fragt nach, `--yes` überspringt die Frage. Das Werkzeug lehnt eine Datei ab, die einem anderen Benutzer gehört als dem, der es ausführt.

```sh
cd <repository-path>
swarmblockctl scenario set scenarios/default.toml --yes
swarmblockctl scenario show
```

Erwartete Ausgabe: `scenario package version <N> set: 8 scenarios`, danach `version: <N>`, `issued:` und die Zeile `scenarios:` mit den acht Namen aus 7.2.

Ein Client ohne `scenario_package` in `client.toml` (6.2) übernimmt das Paket und speichert es. Prüfe es auf dem Client (6.5).

### 7.5 Eigenes lokales Paket

Ein lokales Paket brauchst du nur, wenn ein Client ohne Master-Verteilung arbeiten soll. Die Schritte: Quelldatei (7.3), Signieren (7.1), Kopieren auf den Client (Modus 0644 nach `/etc/swarmblock/scenarios.pkg`) und `scenario_package = "/etc/swarmblock/scenarios.pkg"` in `client.toml`.

Solange `scenario_package` gesetzt ist, ignoriert der Client die Pakete des Masters. Um zurückzuwechseln, entferne die Zeile und starte den Client neu. Er übernimmt dann das Paket des Masters, wenn es neuer ist als das lokale, denn ein Client geht nie auf ein älteres Paket zurück. Ist es älter, führe `scenario set` noch einmal aus: Jedes Hochladen bekommt die aktuelle Zeit als Version.

---

## 8. Testangriff

Dieses Kapitel testet den ganzen Pfad auf einem Client: eine Logzeile, die Erkennung, das Signal, die Bewertung, die Entscheidung und die
Regel in nftables. Es nutzt nur eine Logdatei, die du selbst beschreibst. Niemand wird angegriffen.

Es gibt zwei Tests. Test A ist eine **sofortige lokale Sperre**: der Client sperrt von selbst, die Policy des Masters spielt keine Rolle.
Test B ist eine **Score-Sperre**: der Master entscheidet, was die Test-Policy aus 8.3 braucht. Mache zuerst Test A; er ist die kleinste
Prüfung des Enforcer-Pfads. Der Smoke-Test in `scripts/smoke-inside.sh` macht dasselbe wie Test A.

**Die Test-Adresse.** Nimm eine öffentliche IPv4-Adresse, die du kontrollierst oder die niemand braucht, und die **nicht** im eingebauten
Nie-sperren-Satz liegt. Private, Loopback-, Link-Local-, CGNAT-, Multicast-, reservierte und Dokumentationsbereiche (zum Beispiel
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) werden nie gesperrt. Die Liste steht in `internal/netset/netset.go` (ADR-0016).
In den folgenden Befehlen ist `<test-ip>` diese Adresse.

**Die Reihenfolge zählt.** Der Daemon liest eine Logdatei vom Ende. Zeilen, die geschrieben wurden, bevor der Daemon startete, werden
nicht ausgewertet. Starte immer zuerst den Daemon und schreibe dann die Angriffszeilen.

### 8.1 Test-Szenario verteilen (auf dem Arbeitsplatz)

Das Test-Szenario heißt `ssh-bruteforce`, das die Standard-Policy kennt (7.2). Seine Quelle hat ein Muster: eine Zeile `FAILED login from <Adresse>` in der Test-Logdatei. Lege die Quelle auf dem Arbeitsplatz an:

```sh
cat > ~/test-scenario.toml <<'TOML'
[[scenario]]
name = "ssh-bruteforce"
description = "Test: failed logins written to a log file"
sources = ["file:/var/log/swarmblock-test.log"]
patterns = ['^FAILED login from (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 1
window_secs = 600
severity = 5
TOML
swarmblockctl scenario set ~/test-scenario.toml --yes
swarmblockctl scenario show
```

Erwartete Ausgabe: `scenario package version <N> set: 1 scenarios` und `scenarios: ssh-bruteforce`. Das Test-Paket ersetzt die acht Standardszenarien auf allen Clients. Stelle nach dem Test das Standardpaket wieder her (8.9).

### 8.2 Test-Logdatei und Quelle (auf dem Client-Host)

```sh
sudo touch /var/log/swarmblock-test.log
sudo chmod 0644 /var/log/swarmblock-test.log
```

Füge die Datei zu `[sources]` in `/etc/swarmblock/client.toml` hinzu. Die journald-Zeile aus 6.2 darf bleiben:

```toml
[sources]
journald_units = ["ssh.service"]
files = ["/var/log/swarmblock-test.log"]
```

Starte die Dienste in dieser Reihenfolge neu und prüfe sie:

```sh
sudo systemctl restart swarmblock-enforcer.service
sudo systemctl restart swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Erwartete Ausgabe: zweimal `active`. Der Daemon protokolliert `master reachable`, wenn er verbunden und freigegeben ist (die Freigabe
folgt in 8.4). Bis zur Freigabe meldet der Daemon HTTP `401` vom Master; das ist erwartet.

### 8.3 Test-Policy (auf dem Master-Host)

Die Standard-Policy braucht einen vertrauenswürdigen Client und fünf Minuten Beobachtung, und sie sperrt nie einen einzelnen Client. Die
Test-Policy ändert vier Werte. Jede Änderung ist für Test B nötig; dieselben Werte nutzt der End-to-End-Test des Masters
`internal/e2e/detection_test.go`.

| Schlüssel | Standard | Test | Grund |
|---|---|---|---|
| `allow_single_client` | `false` | `true` | ein Client darf sperren |
| `per_client_cap` | `2` | `4` | ein Client erreicht `0,9 × 4 = 3,6`, mindestens `t_local` (3) |
| `trust.initial_trust` | `0.1` | `0.9` | ein neuer Client zählt voll |
| `min_span_secs` | `300` | `0` | keine fünf Minuten Spanne nötig |

Sichere zuerst die Standard-Policy, damit du sie zurücksetzen kannst (8.9). Dann erzeuge die Test-Policy:

```sh
swarmblockctl zone policy get default > policy-standard.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' \
    -e 's/"initial_trust": 0.1,/"initial_trust": 0.9,/' \
    -e 's/"min_span_secs": 300,/"min_span_secs": 0,/' policy-standard.json > policy-test.json
swarmblockctl zone policy set default policy-test.json --yes
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap|min_span_secs)"'
```

Erwartete Ausgabe: `policy of zone 'default' set`, danach die drei Zeilen mit `true`, `4` und `0`. Antwortet `zone policy set` mit
`invalid policy`, lies die Meldung: sie nennt die Prüfung, die fehlgeschlagen ist.

Die Freigabe in 8.4 gibt dem Client ebenfalls Vertrauen 0,9, daher hängt der Test nicht von `initial_trust` ab.

### 8.4 Client freigeben (auf dem Master-Host)

Die Zone und der Client stammen aus den Kapiteln 5 und 6. Der Client ist bis jetzt ausstehend. Gib ihn mit Vertrauen 0,9 frei:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Erwartete Ausgabe: `client '<client-id>' approved (blocks: cut 0, lifted 0, kept 0, failed 0)`.

### 8.5 Test A: sofortige lokale Sperre (ohne Policy-Änderung)

Der Client sperrt selbst, wenn ein Szenario `unambiguous` ist, sein Adressfeld strukturiert ist und die Quelle eine lokale, rechtegeprüfte
Datei ist. Der Smoke-Test nutzt diesen Pfad mit dem Namen `http-exploit`, den die Standard-Policy kennt. Die Policy spielt hier keine
Rolle. Verteile stattdessen eine Quelle mit diesem Szenario wie in 8.1:

```toml
[[scenario]]
name = "http-exploit"
description = "Test: immediate local block"
sources = ["file:/var/log/swarmblock-test.log"]
patterns = ['^Exploit (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
threshold = 1
window_secs = 600
unambiguous = true
severity = 5
```

Verteile das Paket mit `swarmblockctl scenario set` (8.1) und setze vorher `dry_run = false` (8.6). Schreibe dann eine Zeile:

```sh
echo "Exploit <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null
sleep 20
sudo nft list set inet swarmblock blocklist_v4
```

Erwartete Ausgabe: die Menge mit dem Element `<test-ip>`. Dafür braucht es `dry_run = false` in `enforcer.toml` (8.6). Mit Dry-Run
steht die Adresse in der Liste, aber es wird keine Regel geschrieben. Test A prüft, dass der Enforcer wirklich eine Regel schreibt.
Verteile für Test B das Paket aus 8.1 erneut, bevor du weitermachst.

### 8.6 Enforcer im Dry-Run, dann nicht mehr

Der Enforcer schreibt Regeln nur, wenn `dry_run` auf `false` steht. Lass `dry_run = true` für den ersten Blick auf die Entscheidungen
(Test B). Für Test A und die letzte Prüfung setze es auf `false`:

```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Prüfe die Tabelle nach dem Neustart und der nächsten Zeile:

```sh
sudo nft list ruleset | grep -n "blocklist_v4"
```

Erwartete Ausgabe: mindestens eine Zeile mit `blocklist_v4` in der Tabelle `swarmblock`. Ist die Menge leer, prüfe die Alarme (9.2)
und das Log des Enforcers: `journalctl -u swarmblock-enforcer.service -n 30 --no-pager`.

### 8.7 Test B: Score-Sperre

Nutze die Test-Policy (8.3) und den freigegebenen Client (8.4). Die Score-Sperre braucht die Ereignisse von zwei Ausbrüchen in zwei
verschiedenen Fünf-Minuten-Intervallen, weil ein Client höchstens 3 Ereignisse pro Intervall und Adresse zählt (5.2). Sende den ersten
Ausbruch, warte mehr als fünf Minuten und sende den zweiten:

```sh
for i in 1 2 3; do echo "FAILED login from <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null; done
sleep 330
for i in 1 2 3; do echo "FAILED login from <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null; done
sleep 20
```

Erwartete Ausgabe: keine Ausgabe der Schleife. Prüfe die sechs Zeilen: `sudo tail -n 6 /var/log/swarmblock-test.log`.

Prüfe dann die Entscheidung auf dem Master:

```sh
swarmblockctl decision list --zone default
```

Erwartete Ausgabe: eine Zeile mit dem Ziel `<test-ip>`, der Aktion `block`, der Quelle `local` und einer Punktzahl von mindestens 3.
Gibt es keine Zeile, lies die Meldungen von Kapitel 12 in dieser Reihenfolge: die Zeilen stehen in der Datei, der Daemon ist verbunden
(`master reachable`), die Policy ist die Test-Policy (`zone policy get`), der Client ist mit Vertrauen 0,9 freigegeben (`client list`),
und das Szenario-Paket enthält `ssh-bruteforce`.

Die Entscheidung steht auch in der Liste des Clients. Mit `dry_run = false` (8.6) erscheint die Regel in
`nft list set inet swarmblock blocklist_v4`.

### 8.8 Ergebnis

- Test A ist bestanden, wenn `<test-ip>` nach einer Zeile in `blocklist_v4` steht.
- Test B ist bestanden, wenn `decision list` die Sperre zeigt und mit `dry_run = false` die Regel in nftables steht.

Beide Tests verwenden nur `<test-ip>`; die Entscheidungen laufen nach ihrer Lebensdauer ab (zuerst eine Stunde).

### 8.9 Aufräumen

Entferne die Test-Sperre, stelle Policy und Pakete wieder her und entferne die Test-Quelle. Jeder Schritt ist ein Befehl:

```sh
swarmblockctl decision list --zone default
swarmblockctl decision remove <decision-id> --zone default --yes
swarmblockctl zone policy set default policy-standard.json --yes
```

Nimm die Entscheidungs-ID aus der ersten Spalte. `policy-standard.json` ist die Datei, die du in 8.3 gesichert hast.

Auf dem Client: setze `dry_run = true` wieder, wenn du noch keine Sperren willst, entferne die Zeile `files = ["/var/log/swarmblock-test.log"]`
aus `[sources]` in `client.toml`, verteile das Standardpaket erneut (7.4) und lösche die Testdateien:

```sh
sudo sed -i 's/^dry_run = false/dry_run = true/' /etc/swarmblock/enforcer.toml
sudo rm -f /var/log/swarmblock-test.log
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Entferne die Test-Quelle auf dem Arbeitsplatz: `rm -f ~/test-scenario.toml`.

## 9. Betrieb

### 9.1 Status

| Frage | Befehl | Wo |
|---|---|---|
| Welche Clients gibt es, ihr Zustand, Vertrauen, Adresse, Alarm | `swarmblockctl client list --zone default` | Master |
| Ein Client mit dem letzten Bericht des Enforcers | `swarmblockctl client show <client-id> --zone default` | Master |
| Zähler und Raten einer Zone | `swarmblockctl stats --zone default` | Master |
| Aktive Sperren | `swarmblockctl decision list --zone default` | Master |
| Zustand des Enforcers eines Clients | `sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml` | Client |
| Dienste | `systemctl is-active swarmblock-client.service swarmblock-enforcer.service` | Client |

`client list` zeigt `STATUS` (`pending`, `approved`, `suspended`), `TRUST`, `DRY-RUN`, `LAST-SEEN`, `ADDR`, `ALARM` (der offene
Alarm des Clients) und `COVERING` (die Anzahl der Sperren, die ihn abdecken).

### 9.2 Alarme

Der Master meldet einen Alarm, wenn etwas einen Operator braucht. Jeder Alarm steht im Audit-Log mit der Aktion `alarm.<name>`. Lies sie
mit `swarmblockctl audit --limit 50`. Die Tabelle nennt jeden Alarmnamen, den der Code auslöst, mit der ersten Maßnahme.

| Alarm | Bedeutung | Erste Maßnahme |
|---|---|---|
| `enforcer_unreachable` | der Enforcer eines Clients antwortet dem Daemon nicht | prüfe `swarmblock-enforcer.service` und das Socket `/run/swarmblock/enforcer.sock` auf dem Client |
| `enforcer_report_invalid` | Berichte des Enforcers werden verworfen, weil sie nicht prüfbar sind | prüfe, dass `/etc/swarmblock/master.pub` zu diesem Master gehört (sonst neu registrieren), und die Uhren |
| `enforcer_awaiting_control` | der Enforcer hat seinen ersten Kontrollrahmen noch nicht erhalten | prüfe die Verbindung des Daemons zum Master (`journalctl -u swarmblock-client.service`) |
| `enforcer_list_expired` | der Enforcer hat keine gültige Sperrliste | der Daemon erhält keine Listen: prüfe Verbindung, Netz, Uhr |
| `dry_run_unrequested` | der Enforcer läuft im Dry-Run, der Master hat es nicht verlangt | setze `dry_run = false` in `enforcer.toml` und starte den Enforcer neu, oder bestätige den Dry-Run in der Zone (9.3) |
| `enforcer_rejected` | der Enforcer hat Einträge einer Liste abgelehnt | prüfe die Limits (`[limits]`) und das Backend; lies das Log des Enforcers |
| `enforcer_sync_errors` | der Enforcer hatte Fehler beim Schreiben der Regeln | lies `journalctl -u swarmblock-enforcer.service`; meist fehlt ein nft-Werkzeug oder es ist ein Kernel-Fehler |
| `scenario_version_stale` | der Client nutzt eine andere Szenario-Version als der Master | kopiere das aktuelle Paket auf den Client (7.4) und starte den Daemon neu |
| `signal_own_client` | Signale nennen Adressen deiner eigenen aktiven Clients | ein Client sieht einen Angriff von einer Client-Adresse; prüfe `allowlist` und NAT (6.2, 9.4) |
| `snapshot_truncated` | die Liste überschreitet die Limits; die Sperren mit der niedrigsten Punktzahl fehlen | reduziere die Sperren (ablaufen lassen oder Entscheidungen entfernen) oder erhöhe `max_set_entries` am Enforcer |
| `allowlist_over_cap` | die Allowlist überschreitet das Übertragungslimit und wird gekürzt | kürze die Allowlist; fasse Netze zusammen |
| `client_address_changed` | ein Client kommt von einer anderen Adresse; seine Sperren bleiben, bis ein Operator bestätigt | bestätige die neue Adresse: `client protect-address <id> --zone default --address <ip>` |
| `peer_address_changed` | der Hostname eines Peers zeigt auf neue Adressen; sie schützen nur vor neuen Sperren | beim Peer nachfragen; zum Bestätigen den Endpunkt erneut setzen: `peer update <id> --endpoint <host:port>` |
| `peer_addresses_too_many` | der Hostname eines Peers zeigt auf mehr als 16 Adressen; die Antwort wird ignoriert | den Namen mit dem Peer prüfen oder eine feste Adresse verwenden |
| `admin_wide_block_kept` | eine administrative Breitsperre lässt sich nicht an die Allowlists kürzen und bleibt | prüfe die Sperre: `decision list`, dann entfernen oder eingrenzen |
| `adjustment_failed` | ein Tagesjob konnte die Sperren nicht anpassen | lies das Audit-Log für das fehlgeschlagene Ziel |
| `known_service_pending` | eine Liste bekannter Dienste hat sich geändert und wartet auf Bestätigung | prüfen und bestätigen (9.4) |
| `known_service_refused` | eine Liste bekannter Dienste wurde abgelehnt | prüfe die URL und den Inhalt der Herstellerliste; korrigiere die Quelle |
| `known_service_failed` | eine Liste bekannter Dienste konnte nicht geladen werden | prüfe die URL, DNS und TLS vom Master-Host aus |

### 9.3 Dry-Run

Der Dry-Run berechnet alles, schreibt aber keine Regel. Nutze ihn in der Einführungsphase. Es gibt vier Schalter, vom breitesten zum
engsten:

| Schalter | Befehl oder Schlüssel | Wirkung |
|---|---|---|
| Master | `swarmblockctl master dry-run on --until 24h` (admin) | der Master weist alle Enforcer an, im Dry-Run zu laufen |
| Zone | `swarmblockctl zone dry-run default on --until 24h` (admin) | alle Clients der Zone |
| Client | `swarmblockctl client dry-run <client-id> on --zone default` (admin) | ein Client |
| Enforcer | `dry_run = true` in `enforcer.toml` | lokal; der Enforcer behält die Liste, schreibt aber keine Regel |

`--until` gilt nur für `on`. Ohne es bleibt der Schalter an, bis du ihn ausschaltest. Prüfe den Zustand mit
`swarmblockctl zone list` (Spalte `DRY-RUN`) und `swarmblockctl client list --zone default` (Spalte `DRY-RUN`). Der Alarm
`dry_run_unrequested` (9.2) meldet dir einen Client im Dry-Run, den der Master nicht verlangt hat.

### 9.4 Allowlists und bekannte Dienste

Ein Allowlist-Eintrag wird von der Erkennung nie gesperrt. Er ist ein Netz in CIDR-Schreibweise pro Zeile (eine einzelne Adresse als `/32` bzw. `/128`); `#` beginnt einen Kommentar. Eine Adresse ohne Präfix lehnt der Master ab (422).

```sh
cat > allow-zone.txt <<'TXT'
# Monitoring-Host
<network>   # das Netz, das bleiben soll, zum Beispiel 192.0.2.0/24
TXT
swarmblockctl allowlist set allow-zone.txt --zone default --reason "monitoring network"
swarmblockctl allowlist get --zone default
```

Erwartete Ausgabe des ersten Befehls: `allowlist of zone default set: 1 entries` und gegebenenfalls die angepassten Sperren. Die globale
Allowlist (für jede Zone) nutzt dieselben Befehle ohne `--zone` und braucht die Admin-Rolle. `-` liest von der Standardeingabe.

Bekannte Dienste sind Netze eines Herstellers (zum Beispiel einer Suchmaschine). Sie kommen aus den Schlüsseln `[[known_services]]` (3.3).
Der Master lädt die Listen über HTTPS. Eine neue oder geänderte Liste wartet als `known_service_pending`, bis ein Admin sie bestätigt:

```sh
swarmblockctl known-service list
swarmblockctl known-service confirm <name> --hash <hash>
```

Der `<hash>` ist der Fingerabdruck, den `known-service list --json` für den ausstehenden Zustand zeigt. Die Bestätigung gilt für den
Zustand, den du geprüft hast; ein anderer Zustand wird abgelehnt.

### 9.5 Adressänderungen und Schutz

Ein Client, der von einer anderen Adresse kommt, löst `client_address_changed` aus. Seine Sperren bleiben in Kraft, bis du die neue
Adresse bestätigst. Bestätige sie mit der Adresse, die du geprüft hast:

```sh
swarmblockctl client protect-address <client-id> --zone default --address <new-address>
```

`--address` muss die Adresse sein, die der Client jetzt hat. Eine andere wird abgelehnt. `client show` zeigt beide Adressen.

### 9.6 Client sperren und entsperren

Sperren pausiert einen Client; sein Status wird `suspended`.

```sh
swarmblockctl client suspend <client-id> --zone default
swarmblockctl client unsuspend <client-id> --zone default
```

`unsuspend` gibt den Client nicht wieder frei: er wechselt zu `pending`. Gib ihn erneut frei (5.4). Um einen Client endgültig zu
entfernen: `swarmblockctl client remove <client-id> --zone default --yes`.

### 9.7 Manuelle Sperren

Sperre oder erlaube eine Adresse von Hand. Der Text von `--reason` geht ins Audit-Log. Eine breite Sperre (ein Netz, nicht eine Adresse)
braucht einen Grund und wird durch `max_wide_blocks` und `max_admin_wide_ttl` begrenzt.

```sh
swarmblockctl decision block <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision allow <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision remove <decision-id> --zone default --yes
```

### 9.8 Metriken

`metrics_listen` liefert Prometheus-Text auf `GET /metrics`, Klartext-HTTP, standardmäßig auf Loopback. Außerhalb von Loopback setze
`metrics_token_file` (Modus `0600` oder strenger) und sende das Token als `Authorization: Bearer <token>`. Beispiel einer
Scrape-Konfiguration auf einem Monitoring-Host:

```yaml
scrape_configs:
  - job_name: swarmblock-master
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/swarmblock-metrics.token
    static_configs:
      - targets: ["master.example.org:9464"]
```

Die Metrikennamen beginnen mit `swarmblock_`, zum Beispiel `swarmblock_enforcer_alarms_total` (Zähler nach Alarmname, erscheint nach dem ersten Alarm).

### 9.9 Sicherung und Wiederherstellung

Der Master hat in dieser Version keinen Sicherungsbefehl. Eine konsistente Sicherung braucht die Datenbank und die Schlüssel zusammen mit
der Passphrase. Stoppe den Master, kopiere das Datenverzeichnis und die Passphrase-Datei und starte ihn wieder:

```sh
sudo systemctl stop swarmblock-master.service
sudo tar -C / -czf /root/swarmblock-master-backup.tar.gz var/lib/swarmblock-master etc/swarmblock/passphrase
sudo systemctl start swarmblock-master.service
sudo chmod 0600 /root/swarmblock-master-backup.tar.gz
```

Bringe das Archiv verschlüsselt von dem Host weg. **Die Passphrase liegt im Archiv, daher muss das Archiv so geheim sein wie die
Schlüssel.** Bewahre außerdem eine Kopie der Passphrase im Passwort-Manager auf; ein Archiv ohne Passphrase ist wertlos.

Stelle auf einem frischen Host mit derselben Version wieder her: Pakete installieren (2.1), das Archiv nach `/` entpacken, die Besitzer
prüfen (Modus `0700` für `/var/lib/swarmblock-master`, Besitzer `swarmblock-master`), die Unit installieren (3.2.4) und den Master starten.
Teste die Wiederherstellung, bevor du sie brauchst. 

Für einen Client liegt der Zustand in `/var/lib/swarmblock` (Schlüssel und `state.db`) und `/etc/swarmblock`. Stelle sie genauso wieder her.
Ein Client, der seinen Zustand verliert, registriert sich neu.

### 9.10 Updates

Aktualisiere die Pakete auf einem Client. Laufende Dienste starten die Paketskripte neu:

```sh
sudo apt-get update && sudo apt-get install --only-upgrade swarmblock-client      # Debian, Ubuntu
sudo dnf upgrade swarmblock-client                                                   # Rocky, Alma, RHEL
```

Ohne Repository (Pakete aus 2.4) installierst du die neue Version mit `sudo dpkg -i <datei>.deb` bzw. `sudo dnf install ./<datei>.rpm`; Konfiguration und Schlüssel bleiben erhalten.

Aktualisiere den Master: Dienst stoppen, Binary ersetzen, Dienst starten. Die Store-Migrationen laufen beim Start des Masters, und eine
angewendete Migration darf sich zwischen Versionen nicht ändern. Sichere vorher (9.9).

```sh
sudo systemctl stop swarmblock-master.service
sudo install -m 0755 <new-binary> /usr/bin/swarmblock-master
sudo systemctl start swarmblock-master.service
systemctl is-active swarmblock-master.service
```

Docker: `docker compose pull && docker compose up -d master` in deinem Compose-Verzeichnis (3.1). Ersetze `<new-binary>` durch die Datei
aus `make build` (2.3) oder aus den Paketen. Prüfe die Version nach dem Update im Log: die Startzeile `master running` muss erscheinen.

### 9.11 Schlüssel und Zertifikate

| Element | Lebensdauer | Erneuerung |
|---|---|---|
| Master-CA | 10 Jahre | keine; eine neue CA bedeutet, dass sich jeder Client neu registriert |
| Master-Server-Zertifikat für Clients und Registrierung | 1 Jahr | automatisch, wenn ein Drittel der Lebensdauer übrig ist |
| Client- und Bouncer-Zertifikate | `cert_validity`, standardmäßig 7 Tage | automatisch; der Client erneuert, wenn `renew_remaining_fraction` (Standard ein Drittel) der Lebensdauer übrig ist |
| Signierte Sperrlisten | `list_validity`, standardmäßig 1 Stunde | vom Master laufend erneuert |
| Admin-Zertifikat (HTTPS) | deine Wahl | du; setze `admin_cert_file` und `admin_key_file` erneut |
| Keystore-Passphrase | läuft nicht ab | in dieser Version kein Befehl zum Ändern |

Das Master-Server-Zertifikat erneuert der Master selbst. Für das Client-Zertifikat zeigt der Enforcer-Status (9.1) den Zustand der
Verbindung.

### 9.12 Deinstallation

Entferne einen Client. Stoppe die Dienste, entferne das Paket und behalte den Zustand, falls du zurückkommst:

```sh
sudo systemctl disable --now swarmblock-client.service swarmblock-enforcer.service
sudo systemctl disable --now swarmblock-docker-reader.service 2>/dev/null || true
sudo apt-get remove swarmblock-client        # Debian, Ubuntu
sudo dnf remove swarmblock-client            # Rocky, Alma, RHEL
```

Das Paket behält `/etc/swarmblock`, `/var/lib/swarmblock*` und die Benutzer, weil sie die Schlüssel enthalten. Entferne sie nur, wenn der
Host nie wieder ein Client wird. **Das löscht die Schlüssel.** Bitte vorher den Admin des Masters, den Client zu entfernen (`client remove`).

```sh
sudo rm -rf /etc/swarmblock /var/lib/swarmblock /var/lib/swarmblock-enforcer /var/lib/swarmblock-bouncer
```

Die nftables-Tabelle `inet swarmblock` bleibt nach dem Entfernen des Pakets mit ihren Sperren bestehen. Prüfe sie mit `sudo nft list table inet swarmblock`.
Lösche sie nur, wenn du alle Sperren auf einmal entfernen willst: `sudo nft delete table inet swarmblock`.

Entferne den Master: stoppe und deaktiviere `swarmblock-master.service`, entferne `/etc/systemd/system/swarmblock-master.service` und
`/usr/bin/swarmblock-master`, und entferne `/var/lib/swarmblock-master` nur mit einer geprüften Sicherung (9.9) und ohne Clients, die
noch geschützt werden müssen.

---

## 10. Bouncer

Der Remote-Bouncer übernimmt die Sperrliste des Masters und setzt sie außerhalb der Client-Hosts um: in eine Cloudflare-Liste, in
AWS-WAF-IP-Sets, in einen OPNsense-Alias, zu Reverse-Proxys, die die Liste über HTTPS abholen, und zu Bouncer-Agenten auf FreeBSD (pf)
und Windows (Windows-Firewall). Er ist ein eigenes Binary, `swarmblock-bouncer`. Er registriert sich beim Master wie ein Client, mit
einem Token der Art `bouncer`.

Der Bouncer hat in dieser Version kein Paket. Baue das Binary im Go-Container und installiere es:

```sh
cd <repository-path>
docker run --rm -v "$PWD":/work -w /work -e CGO_ENABLED=0 golang:1.27.5-trixie \
  go build -trimpath -ldflags="-s -w" -o dist/bin/ ./cmd/swarmblock-bouncer
sudo install -m 0755 dist/bin/swarmblock-bouncer /usr/bin/swarmblock-bouncer
/usr/bin/swarmblock-bouncer; echo "exit=$?"
```

Erwartete Ausgabe: die Zeile `swarmblock-bouncer: usage: swarmblock-bouncer <command> [flags]` und dann `exit=1`.

Die Benutzer `swarmblock-bouncer` und das Zustandsverzeichnis `/var/lib/swarmblock-bouncer` stammen aus den sysusers- und tmpfiles-Dateien
aus 3.2.1 (oder 2.1 auf einem Client-Host). Die Beispiele des Bouncers stehen in `packaging/examples/bouncer.toml` und
`packaging/examples/bouncer-agent.toml`.

### 10.1 Bouncer registrieren

Erzeuge auf dem Master ein Token der Art `bouncer` (5.4). Schreibe es dann auf dem Bouncer-Host in eine nur für root lesbare Datei und
registriere als Dienstbenutzer:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# Zeile mit swbe1. in die Datei einfügen, dann:
sudo -u swarmblock-bouncer /usr/bin/swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
```

Erwartete Ausgabe: eine Zeile, die die Zone nennt (der genaue Text ist noch nicht geprüft). Ein Administrator gibt den Bouncer wie einen
Client frei (5.4). Die Freigabe ist `swarmblockctl client approve <bouncer-id> --zone default`. Ohne `--trust` bekommt der Bouncer keinen
Vertrauenswert; Bouncer haben kein Vertrauen (die API lehnt `--trust` für einen Bouncer ab).

Die Registrierung ist in dieser Anleitung nicht getestet. Der Bouncer registriert sich als Dienstbenutzer, der die Master-Schlüsseldatei nicht
selbst installieren kann. Wenn die Ausgabe der Registrierung verlangt, `master.pub` zu installieren, tu das als root mit `install -m 0644`.

### 10.2 `bouncer.toml`

Schlüssel und Standardwerte stammen aus `internal/bouncer/config.go`. Das Beispiel `packaging/examples/bouncer.toml` zeigt alle Ziele.
Minimale Datei für ein Ziel:

```toml
state_dir = "/var/lib/swarmblock-bouncer"
dry_run = true
allowlist = ["192.0.2.0/24"]
never_block = ["198.51.100.7"]

[master]
url = "https://master.example.org:7443"
addr = "master.example.org:7443"

[[targets]]
type = "cloudflare"
name = "cf"
account_id = "<account-id>"
list_id = "<list-id>"
api_token_file = "/etc/swarmblock/cloudflare.token"
```

Ersetze die Platzhalter. `never_block` nennt deine eigenen Adressen, die der Bouncer nie sperrt (Admin-Netze, eigene Ausgangsadressen); der
eingebaute Nie-sperren-Satz aus 5.2 gilt immer. Beginne mit `dry_run = true`; der Bouncer sperrt dann nichts Neues, Entfernungen laufen weiter.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `state_dir` | keiner, Pflicht | Zustand und Rollback-Schutz des Bouncers. |
| `dry_run` | `false` | keine neuen Sperren; Entfernungen laufen weiter. |
| `allowlist` | leer | CIDR-Präfixe, die nie gesperrt werden. |
| `never_block` | leer | Adressen, die nie gesperrt werden (Admin-Netze, Ausgang). |
| `sync_interval_secs` | `30` | Intervall des Abgleichs mit den Zielen. |
| `max_parts` | `1000` | Teilpräfixe aus dem Zerschneiden, insgesamt. |
| `max_wide_blocks` | `4` | Administrative Breitsperren, die der Bouncer durchsetzt. |
| `[master] url`, `addr` | keiner, Pflicht | wie beim Client (6.2). |
| `[master] heartbeat_interval_secs` | `15` | Heartbeat zum Master. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Wartezeit. |
| `[master] renew_remaining_fraction` | `0.3333` | Zeitpunkt der Zertifikatserneuerung. |
| `[[targets]]` | keiner | ein Block pro Ziel; siehe 10.3. |
| `[pull]` | aus | Pull-Endpunkt für Reverse-Proxys (10.4). |
| `[agent_pull]` | aus | Endpunkt für Bouncer-Agenten (10.5). |
| `[metrics] listen` | aus | Metriken des Bouncers (im Beispiel Loopback, Klartext-HTTP: `127.0.0.1:9199`). |

### 10.3 Ziele

Jede Tabelle `[[targets]]` schreibt die Liste in ein externes System. `name` muss eindeutig sein.

**Cloudflare** (`type = "cloudflare"`): die Konto-ID, die Listen-ID und eine Datei mit API-Token (Modus 0600). Schlüssel: `account_id`,
`list_id`, `api_token_file`, `max_entries` (Standard 10000).

**AWS WAF** (`type = "aws_waf"`): Region, Scope, die IPv4- und IPv6-IP-Sets und eine Datei mit Zugangsdaten (Modus 0600). Schlüssel:
`region`, `scope`, `ipset_v4 = { name = "...", id = "..." }`, `ipset_v6 = { ... }`, `credentials_file`, `take_ownership`, `max_entries`
(Standard 10000). Die IP-Sets werden als Ganzes ersetzt. Enthalten sie Einträge, die dieser Bouncer nicht geschrieben hat, hält das Ziel
an, bis du mit `take_ownership = true` bestätigst.

**OPNsense** (`type = "opnsense"`): Basis-URL, der Alias-Name und eine Zugangsdatei. Schlüssel: `base_url`, `alias`,
`api_credentials_file`, `ca_file`, `max_entries` (Standard 50000).

Diese Ziele rufen externe Dienste auf. Sie sind in dieser Anleitung nicht getestet, weil die externen Dienste nicht Teil der Testumgebung
sind. Teste zuerst mit `dry_run = true` und prüfe die Liste in der Konsole des Ziels.

### 10.4 Pull-Endpunkt für Reverse-Proxys

Die Tabelle `[pull]` liefert die Liste über HTTPS an Verbraucher, die sie abholen, zum Beispiel nginx, Traefik oder curl. Jeder Verbraucher
hat ein Bearer-Token. Die Endpunkte sind `GET /v1/blocklist.txt` (Textliste), `GET /v1/snapshot` und `GET /v1/deltas`.

```toml
[pull]
listen = "0.0.0.0:8443"
cert_file = "/etc/swarmblock/pull.crt.pem"
key_file = "/etc/swarmblock/pull.key.pem"
allowed_networks = ["10.0.0.0/8"]
rate_limit_per_min = 60
max_connections_per_ip = 16
```

Das Zertifikat ist ein gewöhnliches PEM-Zertifikat, weil Verbraucher die Post-Quanten-Zertifikate der internen CA nicht prüfen können. Der
Schlüsselaustausch ist nur X25519MLKEM768, daher muss der Verbraucher ihn unterstützen. Prüfe mit einem aktuellen `curl` auf einem Host,
der in `allowed_networks` liegt.

Verwalte die Tokens auf dem Bouncer-Host:

```sh
swarmblock-bouncer pull-token create --config /etc/swarmblock/bouncer.toml --name proxy-1 --networks 10.0.0.0/8 --ttl 720h
swarmblock-bouncer pull-token list --config /etc/swarmblock/bouncer.toml
swarmblock-bouncer pull-token revoke --config /etc/swarmblock/bouncer.toml <token-id>
```

`create` gibt das Token einmal aus. Erwartete Ausgabe von `list`: die Namen und das Ablaufdatum, ohne das Geheimnis. Der Verbraucher sendet
`Authorization: Bearer <token>`. Ohne gültiges Token antwortet der Endpunkt mit `401` und dem Header
`WWW-Authenticate: Bearer realm="swarmblock"`.

### 10.5 Bouncer-Agenten (FreeBSD und Windows)

Ein Agent ist ein kleiner Prozess auf dem Host, der die Liste mit der Firewall des Hosts umsetzt. Der Bouncer bedient Agenten unter
`[agent_pull]`: `listen` (gegenseitiges TLS, Snapshot, Deltas und Erneuerung), `enroll_listen` (TLS ohne Client-Zertifikat, nur für die
Registrierung), eine Passphrase-Datei der CA (mindestens 16 Zeichen), `server_names`, `endpoint` (in die Tokens geschrieben) und die erlaubten Netze.

```toml
[agent_pull]
listen = "0.0.0.0:8444"
enroll_listen = "0.0.0.0:8445"
ca_passphrase_file = "/etc/swarmblock/agent-ca.passphrase"
server_names = ["bouncer.example.org"]
endpoint = "bouncer.example.org:8445"
cert_validity_secs = 604800
allowed_networks = ["10.0.0.0/8"]
```

Erzeuge auf dem Bouncer-Host für jeden Agenten ein Einmal-Token, standardmäßig eine Stunde gültig:

```sh
swarmblock-bouncer agent-token --config /etc/swarmblock/bouncer.toml --name web-1 --ttl 1h
```

Auf dem Agenten-Host hat der Agent mit seiner eigenen Konfigurationsdatei (`packaging/examples/bouncer-agent.toml`) drei Befehle:

```sh
swarmblock-bouncer agent enroll --config /usr/local/etc/swarmblock/agent.toml --token-file <token-file>
swarmblock-bouncer agent fetch --config /usr/local/etc/swarmblock/agent.toml
swarmblock-bouncer agent apply --config /usr/local/etc/swarmblock/agent.toml
```

`fetch` holt die Liste vom Bouncer und prüft die Signatur des Masters mit `master_public_key_file`. `apply` schreibt die Regeln über das
Backend. Die beiden Prozesse laufen getrennt (die Unit-Dateien `swarmblock-bouncer-agent-fetch.service` und
`swarmblock-bouncer-agent-apply.service` für Linux-Hosts). Backends im Beispiel:

- `type = "pf"` auf FreeBSD: eine pf-Tabelle (`table = "swarmblock"`) mit dem Pfad von `pfctl`.
- `type = "windows_firewall"` auf Windows: der PowerShell-Pfad und die Richtungen (`directions = ["inbound"]`). Das Beispiel merkt an, dass
  die Rechtetrennung unter Windows noch nicht verfügbar ist: der Apply-Prozess läuft mit den Rechten, die der Host ihm gibt.

Die Konfigurationswerte des Agenten stehen in `internal/bouncer/agent/config.go`. Ein FreeBSD-Dienstskript ist nicht Teil des Repositorys.
Der Agent und seine Backends sind durch die Tests des Repositorys geprüft, nicht auf den Hosts. Prüfe die Tabelle nach dem ersten Apply
(für pf: `pfctl -t swarmblock -T show`; für Windows: die Firewallregeln auflisten, die der Agent verwaltet).

---

## 11. Peering, Community-Master, Access-Master

Dieses Kapitel verbindet Master miteinander. Ein Peer ist ein anderer Master, der mit deinem Block-Entscheidungen über
gegenseitiges TLS austauscht. Ein Community-Master erzeugt einen Block erst, wenn mehrere unabhängige Betreiber
dasselbe Ziel melden. Ein Access-Master bedient Kleinstmaster, die keinen eigenen Betreiber haben und über ihn einer
Community beitreten. Die Kapitel 1 bis 10 kommen zuerst: dieses Kapitel benutzt die Admin-API, `swarmblockctl` und eine
Zone.

- 11.1 verbindet zwei Peers (a),
- 11.2 richtet einen Community-Master mit Sub-Mastern und Canaries ein (b),
- 11.3 richtet einen Access-Master mit seinem Portal ein (c); die OIDC-Anmeldung steht in 11.4, das Aufheben von Sperren in 11.5,
- 11.6 tritt mit einem Kleinstmaster über einen Access-Master einer Community bei (d).

Jeder Master in diesem Kapitel hat eine eigene CA und eigene Schlüssel. Kopiere `data_dir` oder den Schlüsselspeicher
nicht von einem Master auf einen anderen.

### 11.1 Zwei Peers

Beide Master (A und B) brauchen eine eindeutige `master_id`, eine `operator_id` und, wenn Peers sie erreichen sollen,
einen Peer-Listener. Der Peer-Port (Standard `7445`) muss vom anderen Master erreichbar sein. Beispiel für Master A
(B wird genauso mit seinen eigenen Werten eingerichtet):

```toml
operator_id = "operator-a"
server_names = ["master-a.example.org"]
enroll_public_endpoint = "master-a.example.org:7444"
peer_listen = "0.0.0.0:7445"
peer_endpoint = "master-a.example.org:7445"
```

- `peer_listen`: Adresse des Listeners der Föderation mit gegenseitigem TLS. Leer: der Master hört nicht auf Peers.
- `peer_endpoint`: `host:port`, unter dem Peers diesen Listener erreichen. Er geht in das Peer-Angebot. Leer: Peers
  müssen sich zu diesem Master verbinden.
- `operator_id`: der Betreiber dieses Masters. Master desselben Betreibers zählen als eine Stimme (siehe die Hinweise).
- `server_names`: der erste Eintrag ist der TLS-Servername im Peer-Angebot; die Gegenseite prüft das Zertifikat dagegen.

Füge die Schlüssel dieses Beispiels zur `master.toml` aus Kapitel 3 hinzu; behalte deren `master_id` und `data_dir`. Ein Schlüssel,
der schon existiert, wird geändert und nicht ein zweites Mal eingetragen, denn TOML lehnt doppelte Schlüssel ab.

Starte den Master nach der Änderung neu: `sudo systemctl restart swarmblock-master.service`.

1. **Angebot auf jeder Seite exportieren.** Das Angebot ist öffentlich. Führe den Befehl als Master-Benutzer aus, wie in Kapitel 3:
   ```sh
   sudo -u swarmblock-master /usr/bin/swarmblock-master peer export --config /etc/swarmblock/master.toml --out /tmp/offer-a.json
   ```
   Die Datei enthält einen signierten JSON-Umschlag. Gib sie dem Betreiber des anderen Masters (etwa per
   Dateiübertragung) und entferne die Kopie danach aus `/tmp`.

2. **Auf der anderen Seite importieren und die Fingerabdrücke außerhalb des Kanals vergleichen.** `peer add` zeigt zuerst
   den CA-Fingerabdruck und die Master-Schlüssel-ID des Angebots und fragt nach `yes`. Vergleiche beide Werte per Telefon,
   Signal oder persönlich mit dem Betreiber des anbietenden Masters. Dieser Vergleich ist die einzige Echtheitsprüfung der
   Peering-Beziehung.
   ```sh
   swarmblockctl peer add offer-a.json \
     --role peer \
     --send-enabled true --receive-mode observe \
     --operator-id operator-a \
     --accept-policy accept.json --forward-policy forward.json
   ```
   Erwartete Ausgabe: die Vorschauzeilen `ca fingerprint: ...` und `master key id: ...`, danach die Frage
   `Type yes to import:`. Tippe `yes` nur, wenn beide Werte übereinstimmen. Ein Skript kann stattdessen
   `--fingerprint <ca>:<key-id>` übergeben; der Befehl lehnt ein Angebot ab, dessen Werte abweichen.

   Die Import-Standards sind restriktiv: Rolle `peer`, Vertrauensstufe `observer` mit Vertrauenswert `0`, Empfangsmodus
   `none`, Senden aus. Die Optionen oben öffnen den Peer Schritt für Schritt. `--trust-level` nimmt `untrusted`,
   `observer`, `trusted` oder `core`; `--trust-score` nimmt eine Zahl. `--disabled` importiert den Peer, ohne ihn zu
   aktivieren.

   `accept.json` legt fest, welche Entscheidungen des Peers übernommen werden. Alles, was nicht erlaubt ist, wird
   abgelehnt: ohne `scenarios` wird keine Entscheidung übernommen, ohne `target_zones` fließt nichts hinein.
   ```json
   {
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400,
     "min_score": 0,
     "min_trust_level": "observer",
     "target_zones": ["default"]
   }
   ```
   `forward.json` legt fest, welche Entscheidungen dieses Masters zum Peer gehen. `only_local` ist standardmäßig `true`:
   nur eigene Entscheidungen werden gesendet.
   ```json
   {
     "only_local": true,
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400
   }
   ```
   Die Szenarionamen sind die aus `scenarios/default.toml` oder aus deinem eigenen Szenario-Paket. Manuelle Sperren haben kein
   Szenario; sie werden unter dem Pseudo-Szenario `manual` geprüft. Sie werden nur übernommen, wenn `accept.json` `manual` nennt,
   und nur weitergegeben, wenn `forward.json` `manual` nennt oder keine Liste `scenarios` hat.

   Optional: `--rate-limits <Datei>`, ein JSON-Objekt mit den Schlüsseln `messages_per_minute`, `message_burst`,
   `verify_per_minute` und `verify_burst`. Unbekannte Schlüssel werden abgelehnt. Ohne die Option gelten die Standards.

   Derselbe Import ist über die REST-API möglich (`POST /api/v1/peers/preview`, danach `POST /api/v1/peers`) und auf der
   Panel-Seite **Peers**.

3. **Peer prüfen.**
   ```sh
   swarmblockctl peer list
   swarmblockctl peer show master-b
   ```
   Die Peer-ID ist die `master_id` des anderen Masters. `peer show` zeigt den Verbindungszustand, die Rolle, den
   Empfangsmodus, das Vertrauen und die Policies.

4. **Empfang nach der Beobachtung öffnen.** `observe` speichert nur, was der Peer sendet, zur Anzeige. Wenn die
   Entscheidungen über eine Zeit richtig aussehen, schalte auf `apply` um:
   ```sh
   swarmblockctl peer update master-b --receive-mode apply
   ```

Betrieb eines Peers:

```sh
swarmblockctl peer disable master-b             # deaktiviert den Peer und trennt seine Streams
swarmblockctl peer enable master-b
swarmblockctl peer withdraw master-b            # Notbremse: nimmt alle vom Peer übernommenen Entscheidungen zurück
swarmblockctl peer remove master-b              # entfernt den Peer; sein Schlüssel kommt auf die Widerrufsliste
swarmblockctl peer remove master-b --keep-key   # entfernt den Peer, sein Schlüssel bleibt gültig (erneuter Import möglich)
```

`peer remove` und `peer withdraw` fragen nach einer Bestätigung, außer man gibt `--yes` an. `peer update` ändert außerdem
`--endpoint` (die Adresse, zu der dieser Master verbindet) und `--tls-server-name` (den Namen, den er prüft).

Hinweise:

- **Wer verbindet sich.** Haben beide Master ein `peer_endpoint`, verbindet sich der Master mit der lexikografisch kleineren
  `master_id` mit dem anderen. Ein Master ohne `peer_endpoint` verbindet sich mit jedem Peer, der einen Endpunkt hat; so
  funktionieren Sub-Master, die von außen nicht erreichbar sind (siehe 11.2). Beide Seiten müssen einander importieren.
- **Empfangsmodi.** `apply` übernimmt die Entscheidungen, die das Quorum erreichen, `observe` speichert sie nur, `none`
  verwirft sie. Beginne mit `observe`.
- **Quorum der Zone.** Eine Entscheidung eines Peers wird nur dann zur Sperre, wenn die Policy-Sektion `peer` der Zone erfüllt
  ist: `k_peer` Stimmen, die keine Einzelquellen sind (Standard 2), mit einer Gewichtssumme von mindestens `t_peer`
  (Standard 1.0). Setze das in der Zonen-Policy mit `PUT /api/v1/zones/{zone}/policy` oder im Policy-Editor des Panels.
  Eine Einzelquelle erhöht das Gewicht, zählt aber nie allein.
- **`operator_id`.** Stimmen von Mastern mit demselben Betreiber zählen als eine Stimme.
- **Vertrauen.** Die Stufen `untrusted`, `observer`, `trusted` und `core` setzt man beim Import oder mit `peer update`; den
  Vertrauenswert setzt man mit `--trust-score`. Die Sektion `trust` der Zonen-Policy legt fest, wie sich das Vertrauen eines
  Peers später ändert (`gain_per_confirmation`, `penalty` und weitere).
- **Rollen.** `peer` ist ein gewöhnlicher Master. `upstream_community` ist der Community-Master eines Sub-Masters (11.2 und
  11.6). `downstream_submaster` ist ein Sub-Master eines Community-Masters; nur diese Rolle darf Canary sein.
- **Manuelle Sperren.** Eine enge manuelle Sperre (nicht admin-weit) wird an Peers mit `send_enabled` als Einzelquelle
  weitergegeben. Admin-weite Sperren verlassen den Master nie. Wird eine geteilte Sperre entfernt, geht der Widerruf an die
  Peers.
- **Prüfung bestätigter Community-Entscheidungen.** Eine Community-Entscheidung, die Widersprüche nach ihrer Bestätigung
  anfechten, wird in `GET /api/v1/community` mit `review_needed: true` angezeigt. Sie bleibt aktiv, bis ein Administrator sie mit
  `POST /api/v1/community/decisions/{id}/withdraw` zurückzieht, mit optionalem JSON-Feld `reason` von höchstens 256 Zeichen.
  Die ID ist die `observe_id` oder `block_id` der Entscheidung aus `GET /api/v1/community`. Die Antwort ist 204 bei Erfolg,
  404 bei einer unbekannten oder abgelaufenen Entscheidung, 409, wenn sie schon zurückgezogen ist, und 403 für einen Benutzer
  ohne Admin-Rolle. Kein Beitragender verliert in diesem Fall Vertrauen.

### 11.2 Community-Master mit Sub-Mastern und Canaries

Ein Community-Master sammelt Block-Entscheidungen seiner Sub-Master (Rolle `downstream_submaster`). Er erzeugt eine
Community-Entscheidung erst, wenn mehrere unabhängige Betreiber dasselbe Ziel melden. Die Entscheidung geht zuerst als
**Observe**-Version an einen Canary-Sub-Master. Nach der Canary-Zeit wird sie als **Block**-Version an alle Sub-Master
verteilt. Ein Sub-Master hinterlegt den Community-Master als `upstream_community`; ob ein Community-Block allein wirkt,
entscheidet seine eigene Zonen-Policy (Schritt 5).

**Vor mindestens `k` unabhängigen Betreibern** (verschiedene `operator_id`-Werte) entsteht keine Community-Entscheidung.
Ein einzelner Betreiber kann nie ein Quorum bilden.

1. **Voraussetzungen**
   - Ein eigener Master für den Community-Master, mit eigenem `init` (eigene CA und eigene Schlüssel).
   - `peer_listen` und `peer_endpoint`, von den Sub-Mastern erreichbar, die einen Listener haben (siehe 11.1; ein Sub-Master
     ohne Endpunkt wird in Schritt 4 behandelt).
   - Eine `operator_id` je beteiligtem Betreiber. Es gibt keine ASN-Gewichtung; der Betreiber ist das einzige
     Unabhängigkeitskriterium.

2. **`[community]` auf dem Community-Master aktivieren.** Nötig ist nur `enabled = true`; die übrigen Schlüssel stehen mit
   ihren Standardwerten. Der Abschnitt wird beim Start des Masters geprüft.

   ```toml
   [community]
   enabled = true
   k = 3                              # unabhängige Betreiber je Szenario (Standard 3, Minimum 2)
   t = 1.0                            # Summe der Stimmgewichte je Szenario (Standard 1.0)
   max_weight_per_vote = 0.6          # Obergrenze einer Stimme, muss unter t liegen (Standard 0.6)
   window = "1h"                      # Zeit, in der Beiträge zusammen zählen (Standard "1h")
   canary_period = "1h"               # Beobachtungszeit vor der Freigabe, mindestens "10m" (Standard "1h")
   canary_required = true             # Freigabe erst, wenn ein Canary-Sub-Master die Observe-Version bestätigt hat (Standard true)
   k_dispute = 3                      # widersprechende Betreiber, 2 <= k_dispute <= k (Standard 3)
   t_dispute = 0.8                    # Summe der Widerspruchsgewichte, muss über max_weight_per_vote liegen (Standard 0.8)
   max_new_per_hour = 200             # neue Community-Entscheidungen je Stunde (Standard 200)
   max_new_per_operator_per_hour = 50 # neue Entscheidungen je Betreiber und Stunde (Standard 50)
   max_covered_addresses = 20000      # abgedeckte Adresseinheiten aktiver Entscheidungen (Standard 20000)
   ```

   Weitere Schlüssel mit Standardwerten: `single_source_weight` (`0.1`, das höchste Gewicht einer Einzelquellen-Stimme),
   `max_per_sender` und `max_per_voter` (`1000`), `max_candidates` und `max_decisions` (`10000`), `max_ttl` (`"24h"`),
   `dispute_pause` (`"30m"`), `dispute_pause_max` (`"24h"`), `dispute_min_trust` (`0.2`), `dispute_max_per_hour`
   (`10`), `withdraw_cooldown` (`"24h"`), `decision_retention` (`"7d"`), `penalize_contributors_on_withdraw` (`true`),
   `trust_penalty` (`0.1`) und `trust_penalty_interval` (`"10m"`).

   Der Master startet nicht, wenn `k < 2`, `k_dispute < 2` oder `k_dispute > k`, `max_weight_per_vote >= t`,
   `t_dispute <= max_weight_per_vote`, `canary_period < 10m` oder `dispute_pause_max < dispute_pause` gilt.

   Eine Community entscheidet nie über ein geschütztes Ziel. Geschützt sind die eingebauten Never-Block-Netze, die
   Admin-Netze, die eigenen Adressen dieses Masters, die Adressen seiner Peers, die globale Allowlist
   (`PUT /api/v1/allowlist/global`) und die bekannten Dienste mit `scope = "community"`. Suchmaschinen, CDNs, Root-Server und
   große Resolver sind nicht eingebaut: Trage sie in eine dieser Listen ein. Ein bekannter Dienst wird in `master.toml`
   angelegt und wie in Abschnitt 9.4 verwaltet:

   ```toml
   [[known_services]]
   name = "search-crawler"
   scope = "community"                          # schützt nur den Community-Master; nicht in die Zonen-Allowlists übernommen
   urls = ["https://vendor.example.org/networks.json"]
   ```

   `urls` müssen HTTPS sein.

3. **Angebote tauschen und die Sub-Master importieren.** Vergleiche die Fingerabdrücke außerhalb des Kanals, wie in 11.1.

   - Exportiere das Angebot des Community-Masters (offline, wie in 11.1):
     ```sh
     sudo -u swarmblock-master /usr/bin/swarmblock-master peer export --config /etc/swarmblock/master.toml --out /tmp/offer-community.json
     ```
   - Importiere auf dem Community-Master jeden Sub-Master mit der Rolle `downstream_submaster`, seiner eigenen `operator_id`
     und aktiviertem Senden. Die Community zählt den Beitrag eines Sub-Masters nur, wenn dessen Empfangsmodus `apply` ist;
     Beiträge eines Sub-Masters mit `observe` oder `none` zählen nicht. Setze `apply`, sobald der Sub-Master vertrauenswürdig ist:
     ```sh
     swarmblockctl peer add offer-submaster-a1.json \
       --role downstream_submaster --operator-id operator-a \
       --trust-score 0.5 \
       --send-enabled true --receive-mode apply
     ```
     `--trust-score` ist das Stimmgewicht des Sub-Masters, begrenzt auf `max_weight_per_vote`. Ein Sub-Master mit Vertrauen 0
     trägt nichts bei.
   - Setze `--canary true` auf mindestens einem Sub-Master (nur die Rolle `downstream_submaster` nimmt das an). Ein Sub-Master,
     der später Canary wird, bekommt das mit `swarmblockctl peer update submaster-a1 --canary true`.
   - Importiere auf jedem Sub-Master den Community-Master mit der Rolle `upstream_community`. Seine Entscheidungen gehen mit
     `--send-enabled true` nach oben; der Empfangsmodus beginnt mit `observe`:
     ```sh
     swarmblockctl peer add offer-community.json \
       --role upstream_community \
       --send-enabled true --receive-mode observe \
       --accept-policy accept-community.json
     ```
     Community-Versionen werden nach der Annahme-Policy dieses Peers übernommen, wie bei jeder Peer-Entscheidung (gleiches Format
     wie `accept.json` in 11.1). Ohne `--accept-policy` wird nichts übernommen. Nach der Beobachtungszeit schalte auf
     `apply` um: `swarmblockctl peer update community-c --receive-mode apply`.

4. **Sub-Master, die nur nach außen wählen.** Ein Sub-Master, der von außen nicht erreichbar ist, setzt weder `peer_listen`
   noch `peer_endpoint`. Er verbindet sich selbst mit dem Community-Master und empfängt die Community-Versionen über seine
   eigene Verbindung (Abfrage oder Push). Der Community-Master muss ihn nicht erreichen. Seine `master.toml` braucht nur die
   eigene `master_id`, `operator_id` und die übrigen Einstellungen aus Kapitel 3. Beim Import auf dem Community-Master hat der
   Sub-Master keinen Endpunkt; der Community-Master wartet dann, bis der Sub-Master sich verbindet.

5. **Community-Blöcke auf einem Sub-Master.** Auf einem Sub-Master entscheidet die Zonen-Policy, ob ein Community-Block allein
   wirkt. Ihre Sektion `peer` braucht `"community_counts_as_quorum": true` (Standard `false`), und das Vertrauen des
   Community-Peers muss `t_peer` erreichen (Standard `1.0`). Hebe das Vertrauen nur an, wenn die Zone Community-Blöcke allein
   akzeptieren soll:
   ```sh
   swarmblockctl peer update community-c --trust-score 1.0
   ```
   Ein Community-Block wirkt nur dann allein, wenn alle diese Bedingungen erfüllt sind:
   - der Absender hat die Rolle `upstream_community` und ist der Ursprung des Blocks (kein Weiterleiten, keine Hops);
   - die Entscheidung ist ein Block, keine Observe-Version, und sie ist keine Einzelquelle;
   - das Vertrauen des Community-Peers erreicht `t_peer`.

   Sonst ist der Block eine Stimme im normalen Peer-Quorum der Zone, so dass ein Community-Peer mit niedrigem Wert nie allein
   wirkt. Die Annahme-Policy, `min_score`, die Allowlists und die Never-Block-Menge gelten weiterhin. Der Audit-Eintrag
   `decision.adopt` des Sub-Masters nennt den Grund im Feld `quorum`: `peer_quorum` oder `community_counts_as_quorum`.

6. **So entscheidet der Konsens.** Das sind die Regeln des Community-Masters:
   - **Quorum je Szenario.** Ein Szenario gilt als bestätigt, wenn mindestens `k` unabhängige Betreiber es melden und die Summe
     ihrer Stimmgewichte `t` erreicht. Stimmen für andere Szenarien helfen diesem Quorum nicht und stören es nicht. Stimmen, die
     eine Identität (einen Betreiber oder einen Master) teilen, zählen einmal.
   - **Uneinigkeit.** Erreichen die Stimmen insgesamt `k` und `t`, aber kein einzelnes Szenario ist bestätigt, lautet das Ergebnis
     `scenario_disagreement`. Es entsteht keine Entscheidung; die Kandidaten bleiben offen, bis sie ablaufen oder weitere Stimmen
     kommen.
   - **Median.** Bewertung und Lebensdauer einer Sperre sind der Median der unabhängigen Betreiber. Bei zwei Betreibern zählt der
     niedrigere Wert. Empfehlung: `k >= 3`, damit ein Betreiber die Werte nicht allein setzen kann.
   - **Lebensdauer.** Ein Bericht, dessen Restlaufzeit nicht länger als die Canary-Zeit ist, wird abgelehnt (`expired`). Eine
     Stimme, deren Restlaufzeit auf die Canary-Zeit gefallen ist, zählt nicht mehr. Mit `canary_required = false` liegt die
     Grenze bei einer Sekunde.
   - **Grenzen.** Ein Betreiber an seiner eigenen Stundengrenze (`max_new_per_operator_per_hour`) wird nur für dieses Ziel
     übergangen; die anderen Betreiber behalten ihre Kandidaten. Eine globale Grenze (`max_new_per_hour`, `max_covered_addresses`)
     lehnt die Entscheidung ab und behält alle Kandidaten.
   - **Weitergeleitete Stimmen.** Eine weitergeleitete Stimme kann eine direkte Stimme desselben Betreibers nicht ersetzen. Eine
     weitergeleitete Stimme kostet den Weiterleitenden kein Vertrauen. Bestraft wird nur der Ursprung einer Stimme, und nur bei
     Treffern der eigenen Allowlist oder der eigenen Clients.
   - **Breiterer Bericht.** Ein Bericht für ein breiteres Ziel als eine bestehende Entscheidung bestätigt sie nicht und erzeugt
     keine zweite Entscheidung. Nur eine Entscheidung, die den Bericht abdeckt, bestätigt ihn.
   - **Freigabe.** Mit `canary_required = true` wird eine Entscheidung erst freigegeben, wenn ein Canary-Sub-Master die
     Observe-Version bestätigt hat und seit dieser Zustellung die Canary-Zeit vergangen ist. Ein Sub-Master, der später Canary
     wird, erhält die Observe-Version jeder Entscheidung, die noch im Canary-Stadium ist. Nach der Freigabe erhält jeder
     Sub-Master die Block-Version.
   - **Pause und Rücknahme.** Ein einzelner manueller Widerspruch pausiert eine Entscheidung für `dispute_pause`, insgesamt
     höchstens `dispute_pause_max`. Ein Widerspruchs-Quorum von `k_dispute` Betreibern, deren Gewichte `t_dispute` erreichen,
     nimmt eine nicht bestätigte Entscheidung zurück und sperrt das Ziel für `withdraw_cooldown`. Eine bestätigte Entscheidung
     wird nicht automatisch zurückgenommen; sie geht in die Prüfung (`review_needed`, siehe 11.1).
   - **Widersprüche.** Ein Widerspruch wird nur angenommen, wenn er von einem Sub-Master mit Empfangsmodus `apply`, einer
     Betreiber-ID und einem Vertrauenswert von mindestens `dispute_min_trust` kommt und vom Ursprung stammt. Automatische
     Widersprüche kommen nur von einem Sub-Master, dessen eigene Allowlist oder eigener Client getroffen wurde, und sie gehen nur an
     den Upstream-Master, der die Entscheidung gesendet hat. Sie pausieren oder nehmen nie etwas zurück. Manuelle Widersprüche
     kommen von Betreibern und haben ein eigenes Budget je Betreiber und Stunde, `dispute_max_per_hour`.
   - **Ablehnungen.** Ein abgelehnter Beitrag wird je Peer und Grund höchstens einmal in 10 Minuten auditiert. Begrenzte
     Widersprüche werden ebenso auditiert.

7. **Prüfen, ob es funktioniert**
   - `swarmblockctl community status` zeigt die offenen Kandidaten, die Canary- und verteilten Entscheidungen und die
     Widersprüche. Dieselbe Ansicht gibt es unter `GET /api/v1/community` und auf der Panel-Seite **Community** (Rolle `viewer`
     oder höher).
   - `swarmblockctl peer list` und `swarmblockctl peer show <peer-id>` zeigen Verbindungszustand, Rolle, Empfangsmodus und Vertrauen
     jedes Peers.
   - Audit-Einträge des Community-Masters: `community.decision_created`, `community.decision_promoted`,
     `community.decision_confirmed`, `community.decision_withdrawn`, `community.dispute`, `community.dispute_review`,
     `community.contribution_rejected`, `community.limit_exceeded` und `community.trust_penalty`. Eines Sub-Masters:
     `decision.adopt` (Feld `quorum`), `decision.withdraw` und `peer.reject`.
   - Metriken: `swarmblock_peer_decisions_adopted_total` und `swarmblock_peer_decisions_withdrawn_total` (Label `zone`) sowie
     `swarmblock_peer_messages_total` (Label `result`). Es gibt keine community-spezifischen Metriken und keine
     Community-Alarme.

8. **Häufige Probleme**

   | Symptom | Ursache und Prüfung |
   |---|---|
   | Gar keine Community-Entscheidung | Weniger als `k` verschiedene `operator_id`-Werte mit einer Stimme. Prüfe, dass jeder Sub-Master den Empfangsmodus `apply` und ein Vertrauen über 0 hat. |
   | Kandidaten bleiben offen | Stimmen erreichen `k` für kein Szenario, oder `scenario_disagreement`. Prüfe, welche Szenarien die Sub-Master melden. |
   | Entscheidung bleibt in der Canary-Stufe | Kein Canary-Sub-Master hat die Observe-Version bestätigt, oder die Canary-Zeit ist nicht vergangen. Prüfe `--canary true` auf einem verbundenen Sub-Master. |
   | Community-Block wartet auf einem Sub-Master | Die Zone setzt `community_counts_as_quorum` nicht, oder das Vertrauen des Community-Peers liegt unter `t_peer`. Das normale Quorum braucht dann `k_peer` Stimmen. |
   | `peer.reject` auf einem Sub-Master | Eine Nachricht wurde abgelehnt, etwa mit dem Grund `bad_signature`. Vergleiche die Fingerabdrücke des Angebots erneut. |
   | Peer verbindet sich nicht | Keine Seite erreicht den Endpunkt der anderen, oder die beiden Seiten haben einander nicht importiert. Der Master mit der kleineren `master_id` verbindet sich. |
   | Bestätigte Entscheidung in Prüfung | Der Administrator entscheidet mit `POST /api/v1/community/decisions/{id}/withdraw` (siehe 11.1). |

### 11.3 Access-Master mit Portal

Ein Access-Master bedient Kleinstmaster: kleine Installationen ohne eigenen Betreiber. Er hält die Konten, stellt
Registrierungstoken aus und betreibt das Portal, in dem sich Personen per E-Mail-Link oder mit OIDC registrieren und anmelden
(11.4). Er ist ein gewöhnlicher Master mit `[access] enabled = true`.

Der Access-Master hinterlegt seinen Community-Master: `community_id` nennt ihn, und `community_key_file` enthält dessen
öffentlichen Schlüssel.

1. **Den Community-Schlüssel holen.** Exportiere auf dem Community-Master das Angebot (11.2, Schritt 3) und kopiere es auf den
   Access-Master. Das Angebot enthält den öffentlichen Schlüssel als Base64 im signierten Umschlag. Dieser Befehl dekodiert ihn in
   die rohe Schlüsseldatei. Er braucht `python3`:
   ```sh
   python3 -c 'import base64, json, sys
   env = json.load(open(sys.argv[1]))
   offer = json.loads(base64.b64decode(env["payload"]))
   sys.stdout.buffer.write(base64.b64decode(offer["public_key"]))' /tmp/offer-community.json \
     | sudo tee /etc/swarmblock/community-c.pub > /dev/null
   sudo chmod 0644 /etc/swarmblock/community-c.pub
   wc -c /etc/swarmblock/community-c.pub
   ```
   Erwartete Ausgabe: `1984 /etc/swarmblock/community-c.pub`. Die Datei ist binär: der öffentliche Ed25519- und der
   ML-DSA-65-Schlüssel. Ihre Schlüssel-ID ist die `key_id` des Angebots. Eine Datei anderer Länge wird beim Start abgelehnt.

2. **`[access]` und `[access.portal]` konfigurieren** in der `master.toml` des Access-Masters. Füge diese Schlüssel zur Datei aus
   Kapitel 3 hinzu und behalte deren `master_id` und `data_dir`; ein Schlüssel, der schon existiert, wird geändert, nicht ein
   zweites Mal eingetragen.

   ```toml
   operator_id = "operator-x"
   server_names = ["access.example.org"]
   enroll_public_endpoint = "access.example.org:7444"

   [access]
   enabled = true
   zone = "access"                                   # Zone der Access-Entscheidungen (Standard "access")
   endpoint = "access.example.org:7444"              # host:port des Registrierungs-Listeners, wie Kleinstmaster ihn erreichen
   client_endpoint = "access.example.org:7443"       # host:port des Client-Listeners, wie Kleinstmaster ihn erreichen (Pflicht)
   community_id = "community-c"                      # master_id des Community-Masters
   community_key_file = "/etc/swarmblock/community-c.pub"
   reregister_cooldown = "7d"                        # Wartezeit nach einer Selbstlöschung (Standard "7d")

   [access.portal]
   enabled = true
   listen = "0.0.0.0:8444"                           # TLS-Listener des Portals
   public_url = "https://portal.example.org"         # https, ohne Pfad
   cert_file = "/etc/swarmblock/portal.crt"          # TLS-Zertifikat des Portals
   key_file = "/etc/swarmblock/portal.key"
   link_ttl = "15m"                                  # Lebensdauer eines Anmeldelinks (Standard "15m")
   trusted_proxies = []                              # Reverse-Proxys, deren X-Forwarded-For zählt
   dot_insensitive_domains = ["gmail.com"]           # Standard ["gmail.com"]
   plus_insensitive = false                          # Standard false

   [access.portal.smtp]
   host = "smtp.example.org"
   port = 465
   from = "accounts@example.org"
   implicit = true                                   # TLS ab dem ersten Byte (Port 465); false: STARTTLS ist Pflicht
   username = "swarmblock"
   password_file = "/etc/swarmblock/smtp-password"
   ```

   - `access.endpoint` ist die Adresse des Registrierungs-Listeners (`enroll_listen`, Standard-Port `7444`), wie Kleinstmaster
     ihn erreichen. Der Beitritt eines Kleinstmasters läuft über diesen Listener.
   - `access.client_endpoint` ist die Adresse des Client-Listeners (`client_listen`, Standard-Port `7443`), wie Kleinstmaster
     ihn erreichen. Nach dem Beitritt tauschen sie dort Nachrichten aus und erneuern ihr Zertifikat. Ohne diesen Schlüssel
     startet der Access-Master nicht.
   - Das Portal braucht `smtp` oder mindestens einen Anbieter `[[access.portal.oidc]]` (11.4). Ohne eines von beiden startet der
     Master nicht.
   - Mit `enabled = false` in `[access.portal]` läuft der Access-Master ohne Portal. Kleinstmaster können trotzdem mit einem
     Token beitreten, das ein Administrator ausstellt (Schritt 3).
   - `trusted_proxies` nennt die Reverse-Proxys vor dem Portal (Adressen oder Präfixe). Nur deren `X-Forwarded-For` benennt den
     Client; anderen Peers wird nie vertraut.
   - `disposable_domains_file` (optional) nennt eine Datei mit Wegwerf-Domains, die abgelehnt werden.

   Geheimnisdateien (`password_file`, `client_secret_file`) und die Community-Schlüsseldatei werden nur gelesen, wenn es reguläre
   Dateien ohne symbolischen Link sind, die dem Benutzer gehören, der den Master ausführt, oder root. Geheimnisdateien dürfen keine
   Rechte für Gruppe oder andere haben, etwa Modus `0600`.

   Starte den Master und prüfe das Protokoll:

   ```sh
   sudo systemctl restart swarmblock-master.service
   sudo journalctl -u swarmblock-master.service -n 20 --no-pager
   ```

   Die Access-Zone wird beim ersten Start mit der Standard-Policy angelegt. Der Master startet nicht, wenn die
   E-Mail-Kanonisierung von der beim ersten Start gespeicherten abweicht; die Fehlermeldung nennt `dot_insensitive_domains` und
   `plus_insensitive`. Stelle die bisherigen Werte wieder her. Die Regeln dürfen sich nach der ersten Registrierung nicht ändern.

3. **Erstes Konto und Token anlegen.** Führe das auf einem Arbeitsplatz aus, auf dem `swarmblockctl` für den Access-Master
   eingerichtet ist. Die E-Mail-Adresse wird aus einer Datei gelesen, nie als Argument übergeben:
   ```sh
   printf '%s\n' 'person@example.org' > /tmp/identity.txt
   swarmblockctl access create --identity-file /tmp/identity.txt
   rm /tmp/identity.txt
   swarmblockctl access list
   ```
   `access list` zeigt die Konten mit verdeckter Identität. Nimm daraus die Konto-ID und stelle ein Registrierungstoken aus.
   Das Token wird einmal auf stdout ausgegeben. Speichere es in einer Datei mit Modus `0600`:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   Personen können sich auch selbst im Portal registrieren; ihre Konten erscheinen dann in `access list`.

4. **Konten verwalten**

   ```sh
   swarmblockctl access show <account-id>
   swarmblockctl access stats <account-id>
   swarmblockctl access suspend <account-id>
   swarmblockctl access resume <account-id>
   ```

   `access show` gibt das Konto mit seinen Schlüsseln und Zählern als JSON aus; `access stats` gibt die Zähler aus. `access suspend`
   und `access resume` sperren und entsperren ein Konto. `access remove <account-id>` entfernt es. Mit `--ban` legt es außerdem einen
   Sperreintrag an; bei einem Altkonto nimmt `--identity-file <datei>` zusammen mit `--ban` die Adresse für diesen Eintrag aus der Datei.

5. **Eine Sperre aufheben.** Ein Administrator hebt den Sperreintrag einer Adresse auf. Die Adresse wird aus einer Datei gelesen
   oder mit `-` von stdin, nie als Argument übergeben:
   ```sh
   printf '%s\n' 'person@example.org' | swarmblockctl access unban -
   ```
   Die Aufhebung wird im Audit-Protokoll vermerkt (`access.ban_removed`). Danach kann sich die Adresse wieder registrieren, sofern
   keine Wartezeit nach einer Selbstlöschung mehr läuft.

### 11.4 OIDC-Anmeldung am Portal

Standardmäßig meldet das Portal Benutzer mit einem einmaligen E-Mail-Link an. Zusätzlich kannst du Identity-Provider mit
OpenID Connect (OIDC) anbinden, zum Beispiel Google, Microsoft Entra, GitLab oder Keycloak. Ohne Einträge
`[[access.portal.oidc]]` wird nur der E-Mail-Link angeboten.

Unterstützt werden nur Provider mit OIDC-Discovery: Sie veröffentlichen ihre Endpunkte und Schlüssel unter
`<issuer>/.well-known/openid-configuration`. GitHub wird nicht unterstützt, weil es für die Benutzeranmeldung kein OIDC anbietet.

**Netzziele.** Der Master prüft jede Adresse, zu der er sich verbindet (Discovery, Schlüssel und Token):

- Öffentliche Adressen sind erlaubt.
- Private Adressen (zum Beispiel 10.x, 172.16.x bis 172.31.x, 192.168.x, IPv6 fc00::/7) sind nur für den Host der
  `issuer_url` erlaubt. Ein Provider im internen Netz funktioniert, wenn seine Endpunkte auf diesem Host liegen.
- Loopback (127.0.0.0/8, ::1), Link-Local (169.254.0.0/16, fe80::/10, zum Beispiel der Metadatendienst eines Cloud-Anbieters) und
  Multicast-Adressen werden immer abgelehnt.
- Die Verbindung zu einem Provider ist direkt. Die Umgebungsvariablen `HTTP(S)_PROXY` werden nicht benutzt.

#### 11.4.1 Konfiguration

```toml
[[access.portal.oidc]]
name = "google"                              # eindeutig; der Knopf des Providers trägt diesen Namen; kein "/"
issuer_url = "https://accounts.google.com"   # nur https
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/etc/swarmblock/oidc-google-secret"
allowed_email_domains = ["gmail.com"]        # Pflicht: die E-Mail-Domains, für die dieser Provider bürgt

[[access.portal.oidc]]
name = "keycloak"
issuer_url = "https://sso.example.org/realms/main"
client_id = "swarmblock"
client_secret_file = "/etc/swarmblock/oidc-keycloak-secret"
allowed_email_domains = ["example.org"]
```

- `name` ist die Beschriftung des Anmeldeknopfs und Teil des Startpfads (`/oidc/<name>/start`). Namen müssen eindeutig sein.
- `allowed_email_domains` ist **Pflicht**: ohne sie startet der Master nicht. Jeder Eintrag ist genau eine Domain; Subdomains
  sind nicht enthalten, also erlaubt `example.org` nicht `mail.example.org`. Eine Adresse aus einer anderen Domain wird abgelehnt
  (Audit-Grund `domain`).
- `allowed_email_domains = ["*"]` erlaubt alle Domains. Verwende das nur bei Providern, die Adressen wirklich prüfen. Bei einem
  selbst betriebenen Keycloak oder GitLab mit offener Registrierung, oder bei einer Domain, die jemand anderes registrieren kann,
  kann ein Angreifer dort `opfer@example.org` anlegen. Setze die Liste deshalb für jeden Provider einzeln.
- Das Client-Geheimnis steht nie in der Konfiguration, sondern in `client_secret_file`: eine reguläre Datei ohne Rechte für Gruppe
  oder andere, höchstens 4 KiB. Das Geheimnis landet nicht in Protokollen oder im Audit.
- Das Discovery-Dokument wird beim Start des Masters gelesen. Ein nicht erreichbarer Provider wird jede Minute erneut versucht; das
  Portal läuft solange ohne ihn, und sein Knopf wird nicht angezeigt. Nach einer erfolgreichen Discovery wird das Dokument nicht mehr
  gelesen: Starte den Master nach einer Änderung der Endpunkte des Providers neu.

#### 11.4.2 Redirect-URI beim Provider eintragen

Alle Provider nutzen einen gemeinsamen Callback-Pfad, abgeleitet von `public_url`:

```
<public_url>/oidc/callback
# Beispiel: https://portal.example.org/oidc/callback
```

Trage genau diese URI als autorisierte Redirect-URI beim Provider ein, mit demselben Schema, Host und Pfad. Die Anmeldung nutzt den
Authorization-Code-Flow mit PKCE. Das Client-Geheimnis gehört zu einer Webanwendung beim Provider.

#### 11.4.3 Was akzeptiert wird

- **Nur verifizierte E-Mail-Adressen.** Das ID-Token muss `email` und `email_verified: true` tragen. Ohne bestätigte Adresse gibt es
  keine Anmeldung (Audit-Grund `email_unverified`).
- **Provider ohne `email_verified`** (zum Beispiel Microsoft Entra in einem Firmenmandanten) können mit `trust_unverified_email = true`
  akzeptiert werden. Ein fehlender Anspruch wird dann angenommen; ein ausdrückliches `false` wird immer abgelehnt. Verwende den Schalter
  nur für Mandanten, die zu deiner Organisation gehören, und nur mit den eigenen Domains des Mandanten:
  ```toml
  [[access.portal.oidc]]
  name = "entra"
  issuer_url = "https://login.microsoftonline.com/<tenant-id>/v2.0"
  client_id = "<application-id>"
  client_secret_file = "/etc/swarmblock/oidc-entra-secret"
  allowed_email_domains = ["example.org"]
  trust_unverified_email = true
  ```
  **Warnung:** Mit diesem Schalter vertraust du dem Provider, dass er die Adressen dieser Domains prüft. Ein Konto auf diesen Domains
  kann dann ohne bestätigte Adresse angelegt werden.
- **Wegwerf-Adressen** (Liste `disposable_domains_file`) werden auch bei der OIDC-Anmeldung abgelehnt (Audit-Grund `disposable`).
- **Gesperrte Identitäten** werden abgelehnt. Sowohl die E-Mail-Adresse als auch das Provider-Konto (Aussteller und Subjekt) können
  gesperrt sein (Audit-Grund `banned`).
- **Die Wartezeit nach einer Selbstlöschung** gilt auch für OIDC-Anmeldungen (Audit-Grund `cooldown`).
- **Signaturverfahren.** Das ID-Token muss mit `ES256`, `ES384`, `RS256` oder `EdDSA` signiert sein. Token mit `alg: none` und
  HMAC-Token werden abgelehnt.

#### 11.4.4 Ein Konto, zwei Anmeldewege

Ein Konto gehört zu einer E-Mail-Adresse, egal wie sich der Inhaber anmeldet:

- Wer sich mit einem E-Mail-Link registriert hat und später per OIDC mit **derselben verifizierten Adresse** anmeldet, landet im
  **selben Konto**. Bei der ersten OIDC-Anmeldung wird das Provider-Konto daran gebunden, und der Inhaber wird per E-Mail
  benachrichtigt (Audit-Aktion `access.oidc_bound`). Diese E-Mail nennt den Provider und enthält weder das Subjekt noch ein Token.
- Eine neue Person, die sich per OIDC anmeldet, legt ein Konto an, wenn die Adresse noch unbekannt ist.
- Ein Provider-Konto (Aussteller und Subjekt) ist genau **einem** Konto zugeordnet. Zeigt es später eine **andere** Adresse, wird die
  Anmeldung abgelehnt (Grund `other_address`). Es entsteht kein zweites Konto. Dasselbe gilt, wenn das Konto schon an ein anderes
  Provider-Konto gebunden ist (Grund `other_subject`).
- Die Bindung wird als keyed Hash gespeichert, nie im Klartext. Eine abgelehnte Anmeldung einer schon bekannten Adresse wird als
  `access.oidc_rejected` mit Provider, Grund und einem kurzen Hash der Adresse auditiert, höchstens einmal je Adresse und Stunde.
  Die Adresse selbst wird nie geschrieben.

#### 11.4.5 Betrieb prüfen

- Die Anmeldeseite zeigt je einen Link für jeden bereiten Provider. Ohne bereiten Provider wird nur der E-Mail-Link angezeigt.
- Das Discovery-Dokument eines Providers lässt sich prüfen mit
  `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- Eine fehlgeschlagene Anmeldung zeigt nur eine allgemeine Meldung. Der Audit-Eintrag `access.oidc_rejected` (Feld `reason`) enthält
  die Ablehnungen einer bekannten Adresse: `banned`, `other_address`, `cooldown`, `rate_limited` und `other_subject`. Ablehnungen,
  die vor dem Bekanntwerden der Adresse passieren (zum Beispiel `email_unverified`, `domain`, `disposable` oder ein fehlgeschlagener
  Token-Austausch), werden nicht im Audit-Protokoll festgehalten.

### 11.5 Eine Sperre aufheben

Der Sperreintrag einer Adresse wird mit `swarmblockctl access unban -` aufgehoben, wie in 11.3, Schritt 5 beschrieben.

### 11.6 Kleinstmaster tritt über einen Access-Master einer Community bei

Ein Kleinstmaster ist ein gewöhnlicher Master aus den Kapiteln 1 bis 10 ohne eigenen Betreiber. Er tritt über einen Access-Master einer
Community bei (ADR-0014). Nach dem Beitritt ist der Community-Master ein Peer des Kleinstmasters mit der Rolle `upstream_community`. Ein
Master kann nur beitreten, wenn er kein Access-Master ist und keine Community-Rolle betreibt (`[community] enabled = false`).

1. **Kleinstmaster vorbereiten.** Installiere und initialisiere ihn wie in den Kapiteln 3 und 4, mit eigener `master_id` und eigener
   Admin-API (`admin_listen` und ein API-Token, für `swarmblockctl` eingerichtet wie in Kapitel 4.2). Er braucht keinen Abschnitt
   `[access]` und keinen Abschnitt `[community]`.

2. **Token vom Access-Master holen.** Das Token gehört zu einem Konto des Access-Masters (11.3, Schritt 3). Führe das auf dem
   Arbeitsplatz aus, der für den Access-Master eingerichtet ist:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   Ein Token wird einmal benutzt. Lösche die Datei nach dem Beitritt.

3. **Beitreten.** Führe den Befehl auf dem Arbeitsplatz aus, der für den Kleinstmaster eingerichtet ist (seine Admin-API steht in
   `ctl.toml`, wie in Kapitel 4.2):
   ```sh
   swarmblockctl community join \
     --token-file /tmp/join-token.txt \
     --send --receive-mode observe \
     --accept-policy accept-community.json
   rm /tmp/join-token.txt
   ```
   - `--token-file` ist das Token aus Schritt 2; `-` liest es von stdin.
   - `--send` sendet die Block-Entscheidungen dieses Masters an den Access-Master und über ihn an die Community. Ohne diese Option
     empfängt der Kleinstmaster nur.
   - `--receive-mode` ist `apply`, `observe` oder `none` für die Community-Vorschläge. Beginne mit `observe`.
   - `--accept-policy` (JSON-Datei, gleiches Format wie `accept.json` in 11.1) begrenzt, welche weitergeleiteten Vorschläge übernommen
     werden. Ohne Angabe wird keiner übernommen.

   Die Ausgabe nennt den Access-Master, die Konto-ID und den Community-Master. Der private Schlüssel des Kleinstmasters bleibt in
   seinem Schlüsselspeicher, und das Zertifikat des Kleinstmasters erneuert sich selbst.

4. **Beitritt prüfen**

   ```sh
   swarmblockctl peer list
   swarmblockctl peer show <community-master-id>
   ```

   Der Community-Master erscheint als Peer mit der Rolle `upstream_community`. Die Panel-Seite **Community** hat ein Formular für den
   Beitritt mit denselben Optionen.

5. **Austreten.** Austreten nimmt die von der Community übernommenen Entscheidungen zurück und entfernt den Peer, die
   Mitgliedschaft und die Zugangsdaten des Kleinstmasters. Ein erneuter Beitritt braucht ein neues Token:
   ```sh
   swarmblockctl community leave
   ```
   Der Befehl fragt nach einer Bestätigung; in Skripten übergibst du `--yes`.

Hinweise:

- **Erneuter Beitritt.** Community-Sperren, die der Kleinstmaster vor dem Austritt übernommen hatte, werden nach einem erneuten
  Beitritt nicht wieder übernommen. Sie fehlen bis zu ihrem Ablauf (`max_ttl` des Community-Masters, Standard 24 Stunden).
- **Peer nicht lange deaktivieren.** Solange der Community-Peer deaktiviert ist, erneuert der Kleinstmaster sein Zertifikat nicht.
  Läuft es ab, hilft nur Austreten und ein erneuter Beitritt mit einem neuen Token. Um nur den Empfang anzuhalten, setze
  `swarmblockctl peer update <community-master-id> --receive-mode none`.

---

## 12. Fehlerbehebung

Suche die Meldung, die du siehst, in der linken Spalte. Die mittlere Spalte nennt die übliche Ursache. Die rechte Spalte sagt, was zu tun ist.
Meldungen sind so zitiert, wie die Programme sie ausgeben. Text nach `...` variiert.

| Meldung oder Symptom | Ursache | Behebung |
|---|---|---|
| `unknown key in <file>: <key>` (Master) oder `unknown key <key>` (Client, Enforcer) | ein Schlüssel mit Tippfehler oder in der falschen Tabelle | vergleiche mit den Tabellen in 3.3, 6.2 und 6.4; ein Schlüssel in der falschen Tabelle ist ebenfalls unbekannt |
| `passphrase must be at least 16 characters` | die Passphrase ist zu kurz | erzeuge eine neue Passphrase (3.2.1 oder 3.1.1) vor `init`; ein initialisierter Master kann sie in dieser Version nicht ändern |
| `no passphrase: set passphrase_file or use a systemd credential` | `master.toml` hat kein `passphrase_file`, und kein Credential wird übergeben | setze `passphrase_file` (3.2.2, 3.1.2) |
| `read passphrase: ...` mit einer Meldung zu Modus oder Besitzer | die Datei ist für Gruppe oder andere lesbar oder gehört nicht dem Benutzer, der den Master ausführt | `sudo chown swarmblock-master:swarmblock-master` und `chmod 0600` auf die Datei |
| `master already initialised` | `init` lief ein zweites Mal | normal; führe `init` nicht noch einmal aus |
| `token file: file ...: mode 644 is too permissive` (`swarmblockctl`) | die Token-Datei ist für andere lesbar | `chmod 0600 <datei>`; lege sie mit `install -m 0600` an |
| `user create ... mode 644 is too permissive` | die Passwort-Datei hat dasselbe Problem | `chmod 0600` auf die Passwort-Datei |
| `422 unprocessable: invalid policy: ... allow_single_client: max_trust * per_client_cap (1.8) must reach t_local (3)` | `allow_single_client` ist an, aber ein Client kann die Schwelle nicht erreichen | setze `per_client_cap` auf 4 (5.3) oder verzichte auf den Ein-Client-Modus |
| `307 Temporary Redirect` bei `client approve` | die Client-ID ist leer, daher fehlt der ID-Teil des Pfads | nimm die ID aus der ersten Spalte von `client list --zone default` (5.4) |
| `client list` zeigt nach der Registrierung keine Zeilen | das Token wurde nicht benutzt oder die Registrierung ist fehlgeschlagen | wiederhole 6.3 mit einem neuen Token; lies die Ausgabe von `enroll` |
| `error: service user swarmblock: ... unknown user swarmblock` (Registrierung als root) | die Benutzer der Pakete wurden nicht angelegt | führe 2.1 oder den Schritt `sysusers` aus 3.2.1 aus |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | der Enforcer läuft nicht, oder der Befehl läuft als anderer Benutzer | starte `swarmblock-enforcer.service`; führe den Status-Befehl mit `sudo -u swarmblock` aus |
| `the enforcer needs CAP_NET_ADMIN` | der Enforcer wurde ohne die Fähigkeit gestartet | starte ihn über `swarmblock-enforcer.service` (die Unit setzt `CAP_NET_ADMIN`) |
| Enforcer startet nicht, Fehler bei `master_endpoints` | `master_endpoints` fehlt oder nennt einen Hostnamen | trage die IP-Adresse des Masters als IP-Literal ein (6.4) |
| `scenario package: open ... permission denied` (Client-Log) | die Paketdatei hat Modus `0600` (zum Beispiel unter `umask 077` geschrieben) | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, dann Daemon neu starten |
| `scenario package: open ... (symlinks are refused)` | der Pfad ist ein symbolischer Link | lege an den Pfad eine reguläre Datei |
| `master.pub` vorhanden, Enforcer meldet einen Fehler beim Lesen des Schlüssels | die Datei hat Modus `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` (6.3) |
| Client-Log: `master reachable`, dann `enforcer did not accept the addresses` und eine Schleife zum Wiederverbinden | der Enforcer fehlt, daher kann der Daemon die Adressen des Masters nicht schützen | starte zuerst den Enforcer (6.6) |
| Client-Log: `heartbeat: /v1/heartbeat: HTTP 429` | das Ratenlimit des Masters für Heartbeats; es folgt auf eine Wiederverbindungsschleife | behebe zuerst die Schleife; das Limit gilt pro Client (`[limits]`) |
| Client-Log: wiederholt HTTP `401` vom Master | der Client wartet auf die Freigabe | normal bis zur Freigabe (5.4) |
| die Testzeilen stehen in der Datei, aber keine Entscheidung erscheint | die Datei wurde geschrieben, bevor der Daemon startete (der Daemon liest vom Ende); oder die Policy sperrt nicht | schreibe die Zeilen nach dem Start des Daemons (8.2, 8.7); prüfe die Policy (8.3) |
| `refused: unknown scenario` (oder Grund `unknown` im Audit-Log) | der Szenario-Name steht nicht in der Zonen-Policy | benenne das Szenario um oder nimm den Namen in die Policy auf (7.2) |
| `decision list` ist nach dem zweiten Ausbruch leer | die Policy: die Punktzahl liegt unter `t_local`, das Vertrauen unter 0,3, die Spanne unter `min_span_secs`, oder die Zone hat mehr als einen Client mit `k` über eins | prüfe die vier Bedingungen aus 5.2 mit `zone policy get` und `client list` |
| `alarm` in `client list` (Spalte ALARM) | ein offener Alarm | lies 9.2 zum Namen in `audit`; die erste Maßnahme steht in der Tabelle |
| `enforcer_unreachable`, `enforcer_list_expired` | der Enforcer oder die Verbindung zum Master ist unterbrochen | prüfe `systemctl status` beider Dienste und das Netz zu Port 7443 |
| `dry_run_unrequested` | der Enforcer des Clients läuft im Dry-Run, der Master hat es nicht verlangt | setze `dry_run = false` in `enforcer.toml`, starte den Enforcer neu (9.3) |
| `known_service_failed` | die Herstellerliste kann nicht gelesen werden | prüfe die URL vom Master-Host aus mit `curl -I` (9.4) |
| `docker-reader`: `216/GROUP` | Docker ist nicht installiert, daher gibt es die Gruppe `docker` nicht | installiere Docker und starte den Leser dann neu (2.1) |
| `ss -ltn` zeigt keinen Listener auf `:7443` oder `:7444` | der Master ist nicht gestartet oder beim Start beendet | `journalctl -u swarmblock-master.service -n 50 --no-pager`; die übliche Ursache ist eine der Meldungen oben |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | die Admin-Adresse liegt außerhalb der Admin-Netze, oder sie ist `0.0.0.0` | nimm die Adresse der Schnittstelle innerhalb `admin_allowed_networks` (4.3) |
| `admin listen ... without certificate: plain HTTP is allowed on loopback only` | eine Nicht-Loopback-Admin-Adresse ohne Zertifikat | setze `admin_cert_file` und `admin_key_file`, oder nutze `127.0.0.1` |
| `enroll_public_endpoint host ... must be one of server_names` | der Host des Endpunkts steht nicht in den Zertifikatsnamen | nimm den Host in `server_names` auf und starte den Master neu |
| `swarmblockctl`-TLS-Fehler oder Ablehnung wegen `X25519MLKEM768` | der Admin-Server verhandelt keinen Post-Quanten-Schlüsselaustausch | nutze den aktuellen, aus Go gebauten Server; der Client lehnt klassisches TLS absichtlich ab |
| `docker compose` kann die Passphrase nicht lesen | die Secret-Datei gehört nicht dem Benutzer 65532 | `sudo chown 65532:65532` auf die Secret-Datei (3.1.1) |
