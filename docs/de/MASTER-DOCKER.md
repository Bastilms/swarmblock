[English](../en/MASTER-DOCKER.md) | Deutsch

# swarmblock – Master in Docker

Diese Anleitung richtet den Master mit Docker Compose ein, mit Webpanel. Sie ist vollständig: Dateien, Start, Panel, Token,
Benutzer, Prüfungen, eigenes Zertifikat, Sicherung und Image-Update. Den Master als Systemdienst beschreibt
[MASTER-SERVICE.md](MASTER-SERVICE.md). Ein Schnellstart mit allen Schritten bis zum Client steht in [QUICKSTART.md](QUICKSTART.md).

Ersetze `master.example.org` durch den Namen, unter dem Clients den Master erreichen. Ersetze `<repository-path>` durch den
Pfad des Quellcodes. Du holst ihn mit `git clone --branch v0.4.2 --depth 1 https://git.ar21.de/sebleh/swarmblock.git`. Die Befehle laufen auf dem Docker-Host. Debian 12 hat im Paketarchiv kein Paket für Docker Compose v2, nur v1: Nimm als Docker-Host Debian 13 oder Ubuntu 24.04.

## Befehle auf dem Master ausführen

Alle Befehle dieser Anleitung laufen im Verzeichnis `~/swarmblock-master`, in dem die Datei `docker-compose.yml` liegt.

- Den Master-Befehl (`swarmblock-master`) führst du im laufenden Container aus:

  ```sh
  docker compose exec master /usr/local/bin/swarmblock-master <befehl> --config /etc/swarmblock/master.toml
  ```

- `docker compose run --rm master ...` benutzt du nur für `init`, vor dem ersten Start. Solange der Master läuft, schlägt
  `run` fehl (`Address already in use`), weil der Master eine feste IP-Adresse hat.
- `swarmblockctl` läuft auf dem Docker-Host, nicht im Container (Abschnitt 6).

## 1. Dateien

| Datei | Herkunft | Inhalt |
|---|---|---|
| `docker-compose.yml` | `packaging/docker-compose.yml` | Dienst `master`, Netz `172.28.50.0/24` mit fester Adresse `172.28.50.10`, Ports, Secret |
| `config/master.toml` | `setup.sh`, aus `packaging/docker/master.toml` | Konfiguration, Pfade im Container |
| `config/admin.crt`, `config/admin.key` | `setup.sh` | Zertifikat der Admin-API und des Panels |
| `secrets/keystore_passphrase` | `setup.sh` | Passphrase des Schlüsselspeichers |

Lege das Verzeichnis an und kopiere die Compose-Datei:

```sh
mkdir ~/swarmblock-master && cd ~/swarmblock-master
cp <repository-path>/packaging/docker-compose.yml .
```

Prüfung: `ls` zeigt `docker-compose.yml`.

Images: `git.ar21.de/sebleh/swarmblock-master:panel` enthält den Master mit dem Panel und ist der Standard in der Compose-Datei.
Wähle eine feste Version mit `MASTER_IMAGE` (zum Beispiel `git.ar21.de/sebleh/swarmblock-master:0.4.2-panel`). Das Image ohne Panel
trägt den Tag ohne `-panel`. Lokal baut `make images` im Repository die Images `swarmblock-master:panel` und `swarmblock-master:latest`
(siehe `packaging/README.md`); setze dann `MASTER_IMAGE=swarmblock-master:panel`.

Die Ports sind so veröffentlicht: `7443` (Clients) und `7444` (Registrierung) auf allen Schnittstellen des Docker-Hosts,
`8443` (Admin-API und Panel) nur auf `127.0.0.1`. Der Docker-Host muss `7443` und `7444` für die Client-Netze erreichen lassen;
öffne `8443` nicht für das öffentliche Netz.

Das Netz hat eine feste Adresse. Liegt `172.28.50.0/24` bei dir schon in Benutzung, ändere in `docker-compose.yml` den Subnetz-
Eintrag und die IP `172.28.50.10`, und in `config/master.toml` die Werte `admin_listen` und `admin_allowed_networks` entsprechend.

## 2. Einrichtungsskript und Passphrase

```sh
sh <repository-path>/packaging/docker/setup.sh master.example.org
```

Das Skript legt `config/` und `secrets/` im aktuellen Verzeichnis an. Es erzeugt die Passphrase (32 Zeichen Base64), ein
selbst signiertes Zertifikat für `master.example.org` und `localhost` (365 Tage) und die `master.toml` aus der Vorlage.
Vorhandene Dateien bleiben unverändert, auch wenn du das Skript erneut ausführst. Das Skript gibt keine Geheimnisse aus.

Der Master läuft als Benutzer `65532` im Container. Dieser Benutzer muss die Passphrase und den Admin-Schlüssel lesen können.
Erscheint die Warnung `owner not changed`, führe den ausgegebenen Befehl als root aus:

```sh
sudo chown 65532:65532 secrets/keystore_passphrase config/admin.key
```

Prüfung: `ls -ln secrets config` zeigt `keystore_passphrase` und `admin.key` mit Modus `600`.

**Bewahre eine Kopie der Passphrase im Passwort-Manager auf.** Geht sie verloren, lassen sich die Schlüssel und die Datenbank
nicht mehr öffnen, und jeder Client muss sich neu registrieren. Die Passphrase muss mindestens 16 Zeichen haben.

## 3. Konfiguration `master.toml`

Das Skript schreibt diese Datei aus der Vorlage (Platzhalter ersetzt):

```toml
master_id = "master-1"
data_dir = "/var/lib/swarmblock"
passphrase_file = "/run/secrets/keystore_passphrase"
server_names = ["master.example.org", "localhost"]
enroll_public_endpoint = "master.example.org:7444"
admin_listen = "172.28.50.10:8443"
admin_allowed_networks = ["172.28.50.0/24"]
admin_allowed_origins = ["https://localhost:8443", "https://master.example.org:8443"]
admin_cert_file = "/etc/swarmblock/admin.crt"
admin_key_file = "/etc/swarmblock/admin.key"
admin_panel_dir = "/usr/share/swarmblock/panel"
```

- Die Pfade im Container sind fest: das Secret unter `/run/secrets/`, der Zustand im Volume `/var/lib/swarmblock`, die
  Konfiguration unter `/etc/swarmblock` (Verzeichnis `config/`).
- `admin_listen` ist die Adresse im Container. Sie muss im Netz `admin_allowed_networks` liegen. `0.0.0.0` wird abgelehnt.
- `admin_allowed_origins` nennt den Origin, mit dem der Browser das Panel öffnet. Über den SSH-Tunnel (Abschnitt 5) ist das
  `https://localhost:8443`.
- Alle übrigen Schlüssel: [SETUP.md](SETUP.md), Kapitel „Schlüssel der master.toml“.

Prüfung: `grep -c '^[a-z_]* =' config/master.toml` gibt `11` aus.

## 4. Initialisieren und starten

```sh
docker compose config --quiet && echo "compose file ok"
docker compose run --rm master init --config /etc/swarmblock/master.toml
echo "exit=$?"
docker compose up -d master
docker compose ps
docker compose logs --tail 5 master
```

Erwartete Ausgabe:

- `compose file ok` und `exit=0` nach `init`.
- `docker compose ps` zeigt `master` mit dem Status `running`.
- Die Logzeile enthält `master running` mit `master=master-1`.

Ein zweites `init` schlägt mit `master already initialised` fehl. Das ist richtig. Führe `init` nur einmal aus.

Der Master veröffentlicht `7443` und `7444`. Prüfe von einem anderen Host aus, ob der Port erreichbar ist (zum Beispiel
`nc -vz <docker-host> 7443`).

## 5. Admin-API und Panel im Browser

Die Admin-API und das Panel laufen auf `https://localhost:8443` des Docker-Hosts. Der Port ist nur auf `127.0.0.1` veröffentlicht.

- **Auf dem Docker-Host:** öffne `https://localhost:8443`.
- **Von einem anderen Rechner:** öffne einen SSH-Tunnel und verwende dieselbe Adresse:

  ```sh
  ssh -L 8443:127.0.0.1:8443 <user>@<docker-host>
  ```

  Der Browser verbindet sich dann mit `https://localhost:8443` auf dem eigenen Rechner. Der Origin stimmt mit
  `admin_allowed_origins` überein, und das Zertifikat enthält `localhost`.

Das Panel ist im Image enthalten (Target `master-panel`, Verzeichnis `/usr/share/swarmblock/panel`). Du musst nichts kopieren.

Der Browser warnt beim selbst signierten Zertifikat. Ersetze das Zertifikat durch ein eigenes (Abschnitt 9), oder akzeptiere die
Warnung bewusst.

Prüfung ohne Browser (auf dem Docker-Host):

```sh
curl -s --cacert config/admin.crt https://localhost:8443/ | grep -o '<title>[^<]*</title>'
```

Erwartete Ausgabe: `<title>swarmblock Webpanel</title>`.

## 6. swarmblockctl auf dem Docker-Host

`swarmblockctl` installierst du aus dem Paket-Repository. Die Einrichtung des Repositorys steht in [CLIENT.md](CLIENT.md),
Abschnitt „Paket-Repository einrichten“.

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
swarmblockctl --help | head -n 1
```

Erwartete Ausgabe: `usage: swarmblockctl [options] <command> [arguments] [options]`.

## 7. Erstes API-Token

Das Token erzeugst du im Container. Es geht direkt in eine Datei, die nur du lesen kannst. Danach trägst du die
Verbindung für `swarmblockctl` ein:

```sh
install -d -m 0700 ~/.config/swarmblock
( umask 077; docker compose exec -T master /usr/local/bin/swarmblock-master api-token create \
  --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h > ~/.config/swarmblock/admin.token )
cat > ~/.config/swarmblock/ctl.toml <<TOML
url = "https://localhost:8443"
token_file = "$HOME/.config/swarmblock/admin.token"
ca = "$HOME/swarmblock-master/config/admin.crt"
TOML
swarmblockctl zone list; echo "exit=$?"
```

Erwartete Ausgabe: die Kopfzeile `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` und `exit=0`.

Das Token hat die Rolle `admin` und den Scope `master`. Tausche es, sobald der erste Panel-Benutzer existiert, gegen ein Token für `swarmblockctl` (Abschnitt 8).

## 8. Zone und erster Panel-Benutzer

```sh
swarmblockctl zone create default
```

Erwartete Ausgabe: `zone 'default' created`.

Der Benutzer hat ein Passwort (mindestens 12 Zeichen) und einen TOTP-Code. Schreibe das Passwort in eine Datei, die nur du lesen
kannst:

```sh
install -m 0600 /dev/null ~/.config/swarmblock/password.txt
# Passwort in die Datei schreiben, dann:
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Erwartete Ausgabe: der Hinweis, dass das TOTP-Geheimnis nur einmal angezeigt wird, der URI `otpauth://totp/...` und
`totp_secret: <base32-Geheimnis>`. Trage das Geheimnis jetzt in eine Authenticator-App ein.

Prüfe die Anmeldung im Panel (Abschnitt 5). Danach ersetzt du das Bootstrap-Token durch ein Token für `swarmblockctl` und widerrufst das Bootstrap-Token. Die Reihenfolge ist wichtig: `swarmblockctl` braucht das Token bis zum Schluss.

```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` ist die Spalte `TOKEN-ID` für `bootstrap`. Bestätige mit `y`.

Weitere Benutzer und Rollen: [SETUP.md](SETUP.md), Kapitel „Rollen und Scopes“. Einen Benutzer deaktivierst du mit
`swarmblockctl user disable <name>`.

## 9. Eigenes Zertifikat statt des selbst signierten

Das Zertifikat muss den Namen enthalten, unter dem du den Master im Browser öffnest (`localhost` für den SSH-Tunnel) und
`master.example.org`. Lege die Dateien in `config/` ab:

- `config/admin.crt`: das Zertifikat (PEM), `config/admin.key`: der Schlüssel (PEM, Modus 600, Besitzer 65532).
- Ein Zertifikat einer öffentlichen CA brauchst du in `ctl.toml` nicht mit `ca` zu prüfen; entferne dort die Zeile `ca`.

```sh
sudo chown 65532:65532 config/admin.key
docker compose restart master
docker compose logs --tail 3 master
```

Erwartete Ausgabe: `master running`. Prüfe das Zertifikat mit `swarmblockctl zone list`.

## 10. Szenario-Paket verteilen

Der Master signiert das Paket selbst, wenn du es mit `swarmblockctl` übergibst. Das ist der normale Weg:

```sh
swarmblockctl scenario set <repository-path>/scenarios/default.toml --yes
swarmblockctl scenario show
```

Erwartete Ausgabe: `scenario package version <N> set: 8 scenarios`, dann `version: <N>` und die Namen.

Ein Client, der ohne Master arbeiten soll, braucht ein lokal signiertes Paket. Erzeuge es mit `scenario sign`. Der Container
ist schreibgeschützt; die Quelle und die Ausgabe liegen daher in Mounts. `VOL` ist der Volume-Name aus Abschnitt 13. Der Befehl läuft mit `--network none`, weil der
Container mit fester IP sonst nicht startet. `-in` und `-out` sind Dateien; Standardein- und -ausgabe werden nicht unterstützt:

```sh
VOL=<name-aus-docker-volume-ls>
docker run --rm --network none \
  -v "$VOL":/var/lib/swarmblock \
  -v "$PWD/config:/etc/swarmblock:ro" \
  -v "$PWD/secrets/keystore_passphrase:/run/secrets/keystore_passphrase:ro" \
  -v "<repository-path>/scenarios:/scen:ro" \
  git.ar21.de/sebleh/swarmblock-master:panel \
  scenario sign --config /etc/swarmblock/master.toml -in /scen/default.toml -out /var/lib/swarmblock/scenarios.pkg
```

Erwartete Ausgabe: keine Zeile, `exit=0`. Prüfe das Paket mit demselben `docker run`, aber mit dem Befehl `scenario verify --config /etc/swarmblock/master.toml -in /var/lib/swarmblock/scenarios.pkg`.
Erwartete Ausgabe: `ok: version <N>, 8 scenarios`.

Die Datei liegt dann im Volume. Hole sie mit `docker compose cp master:/var/lib/swarmblock/scenarios.pkg .` und lege sie auf dem
Client ab (Modus 0644, [CLIENT.md](CLIENT.md)).

## 11. Client registrieren und freigeben

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Erwartete Ausgabe: eine Zeile, die mit `swbe1.` beginnt. Übergib sie sicher an den Client ([CLIENT.md](CLIENT.md), Kapitel
„Registrierung“). Das Token ist einmal gültig.

Nach der Registrierung wartet der Client auf die Freigabe:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Erwartete Ausgabe: der Client zeigt `STATUS pending`; nach der Freigabe `client '<client-id>' approved`.

## 12. Prüfen

| Frage | Befehl | Erwartet |
|---|---|---|
| läuft der Master | `docker compose ps` | `master` mit `running` |
| Logs | `docker compose logs --tail 20 master` | keine Fehlerzeile; `master running` beim Start |
| Zonen | `swarmblockctl zone list` | Zone `default` |
| Clients | `swarmblockctl client list --zone default` | `STATUS active` nach der Freigabe |
| aktive Sperren | `swarmblockctl decision list --zone default` | Liste (leer ist normal) |

Metriken (`metrics_listen`) hören im Container auf `127.0.0.1:9464` und sind nicht veröffentlicht. Der Docker-Master liefert sie
in dieser Version nicht von außen.

## 13. Sicherung und Wiederherstellung

Der Master hat keinen eigenen Sicherungsbefehl. Eine konsistente Sicherung braucht das Volume (Datenbank, Schlüssel) und die
Passphrase. Die Passphrase bewahrst du im Passwort-Manager auf; sie liegt nicht im Archiv.

Das Volume heißt `<projekt>_master-data`; das Projekt heißt wie das Verzeichnis. Setze `VOL` auf den Namen aus
`docker volume ls` (er endet auf `_master-data`):

```sh
VOL=<name-aus-docker-volume-ls>
docker compose stop master
docker run --rm -v "$VOL":/data:ro -v "$PWD":/backup alpine:3.22 \
  tar czf /backup/master-data-backup.tar.gz -C /data .
docker compose start master
docker compose logs --tail 3 master
```

Prüfung: `tar tzf master-data-backup.tar.gz | head -3` zeigt `./master.db` und `./keys/`.

**Das Archiv enthält die Schlüssel. Bewahre es so geheim wie die Passphrase, und verschlüssele es, bevor du es vom Host wegbringst.**

Wiederherstellung auf einem frischen Docker-Host (gleiche Version): Verzeichnis und Compose-Datei wie in Abschnitt 1 anlegen,
`config/` und `secrets/` mit der Passphrase aus dem Passwort-Manager befüllen (Abschnitt 2, ohne neue Passphrase), das Volume
einmal leer anlegen und das Archiv einspielen:

```sh
docker compose create master
VOL=<name-aus-docker-volume-ls>
docker run --rm -v "$VOL":/data -v "$PWD":/backup alpine:3.22 \
  sh -c 'cd /data && tar xzf /backup/master-data-backup.tar.gz'
docker compose up -d master
```

Teste die Wiederherstellung, bevor du sie brauchst.

## 14. Image aktualisieren

```sh
docker compose stop master
docker compose pull master
docker compose up -d master
docker compose logs --tail 5 master
```

Die Store-Migrationen laufen beim Start. Sichere vorher (Abschnitt 13). Prüfung: die Logzeile `master running` erscheint. Um eine
bestimmte Version zu nutzen, setze `MASTER_IMAGE` vor dem `pull`, zum Beispiel
`export MASTER_IMAGE=git.ar21.de/sebleh/swarmblock-master:0.4.2-panel`.

## 15. Fehlerbehebung

| Meldung oder Symptom | Ursache | Behebung |
|---|---|---|
| `read passphrase: ...` mit Modus oder Besitzer | die Passphrase gehört nicht 65532 oder ist lesbar für andere | `sudo chown 65532:65532 secrets/keystore_passphrase` und `chmod 600` |
| `passphrase must be at least 16 characters` | Passphrase zu kurz | erzeuge eine neue vor `init` (Abschnitt 2) |
| `Address already in use` bei `docker compose run` | der Master läuft und hat die feste IP | benutze `docker compose exec` (Abschnitt „Befehle auf dem Master ausführen“) |
| `master already initialised` | `init` lief schon | normal |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | `admin_listen` liegt außerhalb des Netzes oder ist `0.0.0.0` | Adresse `172.28.50.10:8443` wie im Muster (Abschnitt 3) |
| `admin listen ... without certificate` | Zertifikat fehlt | Abschnitt 2 erneut ausführen oder Abschnitt 9 |
| `enroll_public_endpoint host ... must be one of server_names` | Endpunkt-Name fehlt in `server_names` | Name ergänzen, `docker compose restart master` |
| Browser: `403` beim Schreiben | `Origin` nicht in `admin_allowed_origins` | Tunnel mit `localhost:8443` benutzen |
| `owner not changed` bei `setup.sh` | Dateien gehören noch dir | den ausgegebenen `chown`-Befehl als root ausführen |

Weitere Meldungen des Masters: [SETUP.md](SETUP.md), Kapitel „Fehlerbehebung“.
