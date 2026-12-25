[English](../en/MASTER-SERVICE.md) | Deutsch

# swarmblock – Master als systemd-Dienst

Diese Anleitung richtet den Master als systemd-Dienst auf einem Linux-Host ein, mit Webpanel. Sie ist vollständig: Binary,
Benutzer, Passphrase, Konfiguration, Initialisierung, Start, Zertifikat, Panel, Token, Benutzer, Prüfungen, Sicherung und
Update. Den Master in Docker beschreibt [MASTER-DOCKER.md](MASTER-DOCKER.md). Einen Schnellstart für Docker mit Client gibt es
in [QUICKSTART.md](QUICKSTART.md).

Ersetze `master.example.org` durch den Namen, unter dem Clients den Master erreichen. Ersetze `<repository-path>` durch den
Pfad des Quellcodes. Du holst ihn mit `git clone --branch v0.4.2 --depth 1 https://git.ar21.de/sebleh/swarmblock.git`. Alle Befehle laufen auf dem Master-Host.

## Befehle auf dem Master ausführen

Der Master-Befehl läuft als Benutzer `swarmblock-master`:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master <befehl> --config /etc/swarmblock/master.toml
```

Dateien, die der Master lesen soll, liegen unter `/etc/swarmblock/` und müssen dem Benutzer `swarmblock-master` oder root
gehören. `swarmblockctl` läuft als normaler Benutzer auf dem Master-Host (Abschnitt 9).

## 1. Binary

Der Master hat kein Paket. Baue ihn aus dem Quellcode (Anhang „Aus dem Quellcode bauen“ in [SETUP.md](SETUP.md)) und installiere
ihn. `make` führt die Bauwerkzeuge in einem Container aus; auf dem Baurechner braucht es dafür Docker, der Master selbst nicht:

```sh
cd <repository-path>
make build
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
/usr/bin/swarmblock-master 2>&1 | head -n 1
```

Erwartete Ausgabe: `swarmblock-master: usage: swarmblock-master <command> -config master.toml [flags]`.

## 2. Benutzer und Verzeichnisse

Die Dateien kommen aus dem Repository. Sie legen den Benutzer `swarmblock-master` und das Verzeichnis `/var/lib/swarmblock-master` an:

```sh
cd <repository-path>
sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
sudo systemd-sysusers swarmblock.conf
sudo systemd-tmpfiles --create swarmblock.conf
id swarmblock-master
sudo install -d -m 0700 -o swarmblock-master -g swarmblock-master /var/lib/swarmblock-master
```

Erwartete Ausgabe von `id`: eine Zeile mit `uid=` und `gid=` für `swarmblock-master`.

## 3. Passphrase

Die Passphrase schützt den Schlüsselspeicher. Mindestens 16 Zeichen. **Bewahre eine Kopie im Passwort-Manager auf.** Geht sie
verloren, lassen sich die Schlüssel und die Datenbank nicht mehr öffnen, und jeder Client muss sich neu registrieren.

```sh
sudo install -d -m 0755 /etc/swarmblock
openssl rand -base64 32 | sudo tee /etc/swarmblock/passphrase >/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase
sudo chmod 0600 /etc/swarmblock/passphrase
sudo ls -l /etc/swarmblock/passphrase
```

Erwartete Ausgabe: `-rw------- 1 swarmblock-master swarmblock-master ... /etc/swarmblock/passphrase`. Der Master lehnt jeden anderen
Modus ab.

## 4. Konfiguration `master.toml`

Ersetze `master.example.org` durch den Namen des Masters. Die Admin-API läuft auf `127.0.0.1:8443` mit HTTPS und dem Zertifikat aus
Abschnitt 5. Das Panel liegt in `/usr/share/swarmblock/panel` (Abschnitt 6).

```sh
sudo tee /etc/swarmblock/master.toml >/dev/null <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock-master"
passphrase_file = "/etc/swarmblock/passphrase"
server_names = ["master.example.org", "localhost"]
enroll_public_endpoint = "master.example.org:7444"
admin_listen = "127.0.0.1:8443"
admin_cert_file = "/etc/swarmblock/admin.crt"
admin_key_file = "/etc/swarmblock/admin.key"
admin_allowed_origins = ["https://localhost:8443"]
admin_panel_dir = "/usr/share/swarmblock/panel"
TOML
sudo chmod 0644 /etc/swarmblock/master.toml
sudo grep -c '^[a-z_]* =' /etc/swarmblock/master.toml
```

Erwartete Ausgabe: `10`. Die Clients erreichen den Master über `7443` (Daten) und `7444` (Registrierung). Der Name
`master.example.org` muss in `server_names` stehen und in `enroll_public_endpoint`. Alle übrigen Schlüssel:
[SETUP.md](SETUP.md), Kapitel „Schlüssel der master.toml“.

Soll der Admin-Zugang über das Netz laufen, setze `admin_listen` auf die Adresse der Schnittstelle, nenne das Netz in
`admin_allowed_networks` und den Origin des Browsers in `admin_allowed_origins`. `0.0.0.0` wird abgelehnt.

## 5. Zertifikat der Admin-API

Das Zertifikat muss den Namen enthalten, unter dem du den Master im Browser öffnest (`localhost` für den SSH-Tunnel) und den Namen
des Masters. Ein Test-Zertifikat (nicht für den Produktivbetrieb):

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/swarmblock/admin.key -out /etc/swarmblock/admin.crt \
  -subj "/CN=master.example.org" -addext "subjectAltName=DNS:master.example.org,DNS:localhost"
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/admin.key
sudo chmod 0600 /etc/swarmblock/admin.key
sudo openssl x509 -in /etc/swarmblock/admin.crt -noout -subject -enddate
```

Erwartete Ausgabe: `subject=CN = master.example.org` und `notAfter=` ein Datum ein Jahr in der Zukunft. Für ein Zertifikat einer
eigenen CA oder einer öffentlichen CA ersetzt du die beiden Dateien und behältst die Modi bei.

## 6. Panel-Dateien

Das Panel ist eine statische Anwendung. `make web` baut sie im Repository nach `web/dist` (Ziel `web` im Makefile: Typprüfung,
Lint, Tests, Build und `npm audit` in einem Node-Container). Kopiere das Ergebnis an den Ort aus `admin_panel_dir`:

```sh
cd <repository-path>
make web
sudo install -d -m 0755 /usr/share/swarmblock/panel
sudo cp -r web/dist/. /usr/share/swarmblock/panel/
```

Prüfung: `ls /usr/share/swarmblock/panel/index.html` zeigt den Pfad.

## 7. Initialisieren

`init` legt die CA, den Signierschlüssel und die Datenbank an. Es läuft einmal als Benutzer des Masters:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml
echo "exit=$?"
sudo ls /var/lib/swarmblock-master /var/lib/swarmblock-master/keys
```

Erwartete Ausgabe: `exit=0`. Die Auflistung zeigt `master.db` und das Verzeichnis `keys` mit `ca.key` und `signing.key`.

Ein zweiter Lauf schlägt fehl: `swarmblock-master: master already initialised` und `exit=1`. Das ist richtig.

## 8. Start

```sh
cd <repository-path>
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/swarmblock-master.service
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master.service
systemctl is-active swarmblock-master.service
sudo ss -ltn | grep -E ':(7443|7444|8443|9464)\s'
sudo journalctl -u swarmblock-master.service -n 5 --no-pager
```

Erwartete Ausgabe:

- `active`.
- vier `LISTEN`-Zeilen: `*:7443`, `*:7444`, `127.0.0.1:8443` und `127.0.0.1:9464`.
- eine Logzeile `master running` mit `master=master-1`.

Die Listener öffnen sich kurz nach dem Start. Fehlen sie, wiederhole `ss` nach zwei Sekunden. Ist der Dienst nicht `active`, lies
`sudo journalctl -u swarmblock-master.service -n 50 --no-pager` und die Fehlerliste unten.

## 9. swarmblockctl und API-Token

`swarmblockctl` installierst du aus dem Paket-Repository (Einrichtung in [CLIENT.md](CLIENT.md), Abschnitt „Paket-Repository
einrichten“):

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
```

Erstelle das erste Token für den Admin-Zugang. Es geht direkt in eine Datei, die nur du lesen kannst. Danach trägst du
die Verbindung für `swarmblockctl` ein:

```sh
install -d -m 0700 ~/.config/swarmblock
( umask 077; sudo -u swarmblock-master /usr/bin/swarmblock-master api-token create \
  --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h > ~/.config/swarmblock/admin.token )
sudo install -m 0644 /etc/swarmblock/admin.crt ~/.config/swarmblock/admin.crt
cat > ~/.config/swarmblock/ctl.toml <<TOML
url = "https://localhost:8443"
token_file = "$HOME/.config/swarmblock/admin.token"
ca = "$HOME/.config/swarmblock/admin.crt"
TOML
swarmblockctl zone list; echo "exit=$?"
```

Erwartete Ausgabe: die Kopfzeile `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` und `exit=0`.

## 10. Zone und erster Panel-Benutzer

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

Öffne `https://localhost:8443` im Browser. Auf einem anderen Rechner öffnest du zuerst den Tunnel
`ssh -L 8443:127.0.0.1:8443 <user>@<master-host>` und verwendest dieselbe Adresse. Melde dich als `alice` an. Der Browser warnt vor
dem Zertifikat, solange es nicht von einer CA stammt, der du vertraust.

Danach ersetzt du das Bootstrap-Token durch ein Token für `swarmblockctl` und widerrufst das Bootstrap-Token. Die Reihenfolge ist wichtig: `swarmblockctl` braucht das Token bis zum Schluss.

```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` ist die Spalte `TOKEN-ID` für `bootstrap`. Bestätige mit `y`.

Weitere Rollen und Scopes: [SETUP.md](SETUP.md), Kapitel „Rollen und Scopes“.

## 11. Szenario-Paket

Der Master signiert das Paket selbst, wenn du es mit `swarmblockctl` übergibst. Das ist der normale Weg:

```sh
swarmblockctl scenario set <repository-path>/scenarios/default.toml --yes
swarmblockctl scenario show
```

Erwartete Ausgabe: `scenario package version <N> set: 8 scenarios`, dann `version: <N>` und die Namen.

Ein lokal signiertes Paket (für einen Client ohne Master) erzeugst du so:

```sh
cd <repository-path>
sudo install -m 0644 scenarios/default.toml /etc/swarmblock/scenarios.toml
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario sign \
  -config /etc/swarmblock/master.toml -in /etc/swarmblock/scenarios.toml -out /var/lib/swarmblock-master/scenarios.pkg
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario verify \
  -config /etc/swarmblock/master.toml -in /var/lib/swarmblock-master/scenarios.pkg
```

Erwartete Ausgabe: `ok: version <Zahl>, 8 scenarios`. Die Quelldatei muss root oder dem Master-Benutzer gehören. Der Client
übernimmt das Paket nach [CLIENT.md](CLIENT.md), Kapitel „Szenario-Paket“.

## 12. Client registrieren und freigeben

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Erwartete Ausgabe: eine Zeile, die mit `swbe1.` beginnt. Übergib sie sicher an den Client. Das Token ist einmal gültig.

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Erwartete Ausgabe: der Client zeigt `STATUS pending`; nach der Freigabe `client '<client-id>' approved`.

## 13. Prüfen

| Frage | Befehl | Erwartet |
|---|---|---|
| läuft der Dienst | `systemctl is-active swarmblock-master.service` | `active` |
| Listener | `sudo ss -ltn \| grep -E ':(7443\|7444\|8443\|9464)'` | vier Zeilen |
| Logs | `sudo journalctl -u swarmblock-master.service -n 20 --no-pager` | `master running` beim Start |
| Metriken | `curl -s http://127.0.0.1:9464/metrics \| grep -m 1 '^# HELP swarmblock_'` | eine Zeile mit `# HELP swarmblock_` |
| Clients | `swarmblockctl client list --zone default` | `STATUS active` nach der Freigabe |

Metriken brauchen einen Messwert erst nach dem ersten Ereignis. Außerhalb von Loopback setze `metrics_token_file`
([SETUP.md](SETUP.md), Schlüssel der `master.toml`).

## 14. Sicherung und Wiederherstellung

Der Master hat keinen eigenen Sicherungsbefehl. Stoppe den Master, sichere das Datenverzeichnis und `/etc/swarmblock` (Konfiguration, Zertifikate, Passphrase), und starte ihn
wieder:

```sh
sudo systemctl stop swarmblock-master.service
sudo tar -C / -czf /root/swarmblock-master-backup.tar.gz var/lib/swarmblock-master etc/swarmblock
sudo systemctl start swarmblock-master.service
sudo chmod 0600 /root/swarmblock-master-backup.tar.gz
```

**Das Archiv enthält die Passphrase und die Schlüssel. Bringe es verschlüsselt vom Host weg. Bewahre außerdem eine Kopie der
Passphrase im Passwort-Manager auf.**

Wiederherstellung auf einem frischen Host mit derselben Version: Binary (Abschnitt 1), Benutzer (Abschnitt 2) und Panel-Dateien (Abschnitt 6) einrichten, das Archiv nach `/` entpacken (es enthält `/etc/swarmblock` und `/var/lib/swarmblock-master`), die Besitzer prüfen (`/var/lib/swarmblock-master` gehört `swarmblock-master`, Modus `0700`), die Unit (Abschnitt 8) installieren und den Master starten. Teste die Wiederherstellung, bevor du sie brauchst.

## 15. Update

```sh
sudo systemctl stop swarmblock-master.service
cd <repository-path> && make build
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
sudo systemctl start swarmblock-master.service
systemctl is-active swarmblock-master.service
```

Die Store-Migrationen laufen beim Start. Sichere vorher (Abschnitt 14). Prüfung: `master running` in `sudo journalctl`.

## 16. Fehlerbehebung

| Meldung oder Symptom | Ursache | Behebung |
|---|---|---|
| `no passphrase: set passphrase_file or use a systemd credential` | `passphrase_file` fehlt | Abschnitt 4 |
| `read passphrase: ...` mit Modus oder Besitzer | die Datei ist lesbar für andere oder gehört nicht dem Master-Benutzer | `sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase` und `chmod 0600` |
| `passphrase must be at least 16 characters` | Passphrase zu kurz | erzeuge eine neue vor `init` (Abschnitt 3) |
| `master already initialised` | `init` lief schon | normal |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | Admin-Adresse liegt außerhalb der Admin-Netze oder ist `0.0.0.0` | Adresse der Schnittstelle innerhalb `admin_allowed_networks` |
| `admin listen ... without certificate` | Zertifikat fehlt | Abschnitt 5 |
| `enroll_public_endpoint host ... must be one of server_names` | Endpunkt-Name fehlt in `server_names` | Name ergänzen, Dienst neu starten |
| `ss -ltn` zeigt keinen Listener | der Master ist beim Start beendet | `sudo journalctl -u swarmblock-master.service -n 50 --no-pager` |
| Browser: `403` beim Schreiben | `Origin` nicht in `admin_allowed_origins` | Tunnel mit `localhost:8443` benutzen |

Weitere Meldungen des Masters: [SETUP.md](SETUP.md), Kapitel „Fehlerbehebung“.
