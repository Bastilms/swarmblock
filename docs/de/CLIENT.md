[English](../en/CLIENT.md) | Deutsch

# swarmblock – Client

Diese Anleitung installiert und konfiguriert den Client-Daemon auf einem Linux-Host. Der Master läuft woanders
([MASTER-DOCKER.md](MASTER-DOCKER.md) oder [MASTER-SERVICE.md](MASTER-SERVICE.md)). Der Schnellstart mit allen Schritten steht in
[QUICKSTART.md](QUICKSTART.md).

Ein Client-Host führt zwei Dienste aus und, wenn er Docker-Logs liest, einen dritten:

- `swarmblock-client.service`: der Daemon. Er liest die Log-Quellen, erkennt Angriffe mit den Szenarien, sendet Signale an den
  Master und empfängt die signierten Sperrlisten.
- `swarmblock-enforcer.service`: der Enforcer. Er läuft als eigener Benutzer mit nur `CAP_NET_ADMIN` und setzt die Sperrliste
  mit nftables um. Der Daemon startet nur zusammen mit ihm.
- `swarmblock-docker-reader.service`: liest Docker-Container-Logs für den Daemon (Abschnitt „Log-Quellen“).

Führe alle Befehle dieser Anleitung als root (oder mit `sudo`) auf dem Client-Host aus, sofern nicht anders angegeben.

## Paket-Repository einrichten

Die Pakete liegen in der öffentlichen Registry `https://git.ar21.de/api/packages/sebleh/`.

### Debian und Ubuntu (apt)

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc \
  https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

Prüfung: `apt-cache policy swarmblock-client | head -3` zeigt eine Zeile `Installed:` oder `Candidate:` mit der Version (zum
Beispiel `0.4.2-1`) und eine Quellzeile mit `git.ar21.de`.

Den Admin-CLI `swarmblockctl` installierst du auf dem Master-Host oder der Arbeitsstation genauso, mit oder ohne Client:
`sudo apt-get install swarmblockctl`. Es hat keine Abhängigkeiten, startet keinen Dienst und legt keinen Benutzer an.
Prüfung: `swarmblockctl --help | head -n 1` zeigt `usage: swarmblockctl [options] <command> [arguments] [options]`.

### Rocky, Alma, RHEL 9 (dnf)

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

Prüfung: `rpm -q swarmblock-client` zeigt `swarmblock-client-0.4.2-1.x86_64` (oder `.aarch64`). Für `swarmblockctl` gilt
`sudo dnf install swarmblockctl`.

Meldet `dnf` oder `apt` einen Signatur- oder Prüfsummenfehler, halte an und prüfe die Schlüssel-URL und die Registry, bevor du
eine Einstellung änderst. Beide Paketverwalter lehnen einen geänderten Index und ein geändertes Paket ab. Schalte die Prüfung
nicht ab, um an einem solchen Fehler vorbeizukommen.

Die installierte Version zeigt `swarmblock-client --version`.

### macOS

`swarmblockctl` gibt es auch für macOS, ab Version 0.4.2, als einfache Datei ohne Paket: `arm64` für Macs mit Apple-Silicon,
`amd64` für Intel-Macs. Lade die Datei deiner Version von der Release-Seite herunter, `https://git.ar21.de/sebleh/swarmblock/releases`,
zusammen mit `SHA256SUMS`. Die Beispiele nutzen Version 0.4.2 auf Apple Silicon; für einen Intel-Mac nimmst du `darwin_amd64`.

Prüfe die Prüfsumme (die Zeile mit dem Dateinamen wird mit der heruntergeladenen Datei verglichen):

```sh
cd ~/Downloads
grep 'swarmblockctl_0.4.2_darwin_arm64$' SHA256SUMS | shasum -a 256 -c -
```

Mache nur weiter, wenn die Ausgabe mit `: OK` endet. Sonst lösche die heruntergeladene Datei und lade sie erneut herunter.
Die Prüfsumme zeigt nur, dass der Download mit dem Eintrag auf der Release-Seite übereinstimmt. Sie beweist nicht, wer die
Datei gebaut hat, denn es gibt keine Signatur.

Mache die Datei ausführbar und lege sie in einen Ordner deines Benutzers, `~/bin`. Dafür brauchst du kein `sudo`:

```sh
chmod +x swarmblockctl_0.4.2_darwin_arm64
mkdir -p ~/bin
mv swarmblockctl_0.4.2_darwin_arm64 ~/bin/swarmblockctl
```

Ist `~/bin` noch nicht im `PATH`, ergänze in `~/.zshrc` diese Zeile und öffne danach ein neues Terminal: `export PATH="$HOME/bin:$PATH"`.

Prüfung: `swarmblockctl --version` zeigt `swarmblockctl 0.4.2`.

Gatekeeper: Die Datei ist nicht signiert und nicht notarisiert. Lädt ein Browser sie herunter, setzt macOS das
Quarantäne-Kennzeichen, und der erste Start wird blockiert. Entferne das Kennzeichen nur, wenn du der Release-Seite vertraust.
Die Prüfsumme beweist nicht, dass die Datei echt ist; sie zeigt nur, dass der Download zur Release-Seite passt:

```sh
xattr -d com.apple.quarantine ~/bin/swarmblockctl
```

Hat die Datei kein Quarantäne-Kennzeichen (weil du sie etwa ohne Browser kopiert hast), meldet `xattr`, dass das Attribut
nicht existiert. Das ist harmlos.

### Was das Paket installiert

- `/usr/bin/swarmblock-client`
- die Units `swarmblock-client.service`, `swarmblock-enforcer.service` und `swarmblock-docker-reader.service` in
  `/usr/lib/systemd/system/`
- `/usr/lib/sysusers.d/swarmblock.conf` und `/usr/lib/tmpfiles.d/swarmblock.conf`
- Beispielkonfigurationen und Lizenzdateien in `/usr/share/doc/swarmblock-client/`

Es installiert keine `/etc/swarmblock/client.toml` oder `enforcer.toml`. Es startet keinen Dienst.

| Benutzer | Zweck |
|---|---|
| `swarmblock` | Client-Daemon, Gruppe `swarmblock` |
| `swarmblock-enforcer` | Enforcer; Mitglied der Gruppe `swarmblock` |
| `swarmblock-docker` | Docker-Log-Leser; bekommt die Gruppe `docker` nur, während er läuft |

Der Docker-Log-Leser braucht die Gruppe `docker`. Installiere Docker, bevor du diese Unit startest. Ohne Docker schlägt die Unit
mit dem Status `216/GROUP` fehl.

Prüfung: `id swarmblock && id swarmblock-enforcer` zeigt zwei Zeilen mit `uid=`. Die Zeile des Enforcers enthält `groups=` mit
`swarmblock`.

## Konfiguration und Installation prüfen

```sh
id swarmblock-enforcer
systemctl cat swarmblock-client.service | head -3
nft --version
```

Erwartete Ausgabe: der Enforcer-Benutzer mit `groups=` einschließlich `swarmblock`; die ersten Zeilen der Unit, die mit
`# /lib/systemd/system/swarmblock-client.service` beginnen; und eine Versionszeile wie `nftables v1.0.9 (...)`.

Fehlt `nft`, installiere das Paket `nftables`. Das Paket empfiehlt es, daher ist es normalerweise vorhanden.

## client.toml

Lege `/etc/swarmblock/client.toml` an. Ersetze `master.example.org` durch den Namen des Masters (derselbe Name wie in seinen
`server_names`). `allowlist` nennt die Netze, die dieser Client nie sperren soll (eigene Netze, Management-Netz).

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
  `host:port`, mit dem sich der Client verbindet. Beide können sich unterscheiden, zum Beispiel wenn der Name auf eine andere
  Adresse auflöst.
- `journald_units` nennt die systemd-Units mit `.service`. Die Quellen-ID ist die Unit ohne `.service` (`journald:ssh`). Auf
  Debian und Ubuntu heißt der SSH-Dienst `ssh.service`, auf Rocky, Alma und RHEL `sshd.service`.
- Ohne Quelle erkennt der Daemon nichts. Weitere Quellen: Abschnitt „Log-Quellen“.

Schlüssel der `client.toml` (aus `internal/client/config.go`). Unbekannte Schlüssel werden abgelehnt. Für weggelassene Schlüssel
gelten die Standardwerte.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `state_dir` | keiner, Pflicht | Zustandsdatenbank `state.db` und Schlüssel (`keys/`). Die Unit legt es als `/var/lib/swarmblock` an. |
| `service_user` | `swarmblock` | Benutzer, der den Daemon ausführt. Die Registrierung als root übergibt den Zustand an diesen Benutzer. |
| `master_key_file` | `/etc/swarmblock/master.pub` | Angehefteter öffentlicher Schlüssel des Masters. Wird bei der Registrierung geschrieben. |
| `enforcer_socket` | `/run/swarmblock/enforcer.sock` | Socket des Enforcers. Muss absolut sein. |
| `scenario_package` | leer | Lokales signiertes Paket (Abschnitt „Szenario-Paket“). Ist es gesetzt, wird das Paket vom Master ignoriert. |
| `allowlist` | leer | CIDR-Präfixe, die die Erkennung nie sperrt. |
| `trusted_proxies` | leer | CIDR-Präfixe, deren Header `X-Forwarded-For` die Erkennung liest. |
| `batch_interval_secs` | `2` | Signale werden gebündelt gesendet; 1 bis 5 Sekunden. |
| `batch_max` | `100` | Signale pro Bündel; 1 bis 500. |
| `[master] url` | keiner, Pflicht | `https://host[:port]`, ohne Pfad, ohne Benutzername. |
| `[master] addr` | keiner, Pflicht | `host:port`, das angewählt wird. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Wartezeit beim Wiederverbinden. |
| `[master] heartbeat_interval_secs` | `30` | Heartbeat zum Master. |
| `[master] renew_remaining_fraction` | `0.3333` | Zertifikatserneuerung, wenn dieser Anteil der Lebensdauer übrig ist. Zwischen 0 und 1. |
| `[sources] files` | leer | Absolute Pfade der zu lesenden Logdateien. |
| `[sources] journald_units` | leer | systemd-Units, die über `journalctl` gelesen werden. |
| `[sources] journalctl_path` | `/usr/bin/journalctl` | Pfad von `journalctl`. Absolut. |
| `[sources.syslog]` | aus | Syslog-Empfänger über TCP, optional TLS. |
| `[sources.docker]` | aus | Docker-Container über den Leser. |
| `[sources.kubernetes]` | aus | Pod-Logs vom Knoten. |
| `[immediate] ttl_secs` | `3600` | Lebensdauer einer sofortigen Sperre, die der Daemon selbst startet. |
| `[immediate] limit` | `3` | Erlaubte sofortige Sperren pro Zeitraum. |
| `[immediate] period_secs` | `3600` | Zeitraum des Limits für sofortige Sperren. |

## Registrierung

Die Registrierung braucht ein Token vom Master (Anleitung des Masters, Abschnitt „Client registrieren und freigeben“). Die Zone
muss vorher existieren. Schreibe das Token in eine Datei, die nur root lesen kann, dann registriere:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# Datei im Editor öffnen, die eine Zeile mit swbe1. einfügen und speichern
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
echo "exit=$?"
sudo rm -f /etc/swarmblock/enroll.token
```

Erwartete Ausgabe: `enrolled as client <client-id> in zone default; master key installed as /etc/swarmblock/master.pub;
waiting for approval by an administrator` und `exit=0`. Notiere die `<client-id>`; du brauchst sie für den Enforcer und die
Freigabe.

Prüfe die Schlüsseldatei und den Zustand:

```sh
sudo ls -l /etc/swarmblock/master.pub
sudo ls -ld /var/lib/swarmblock /var/lib/swarmblock/keys
```

Erwartete Ausgabe: `master.pub` mit Modus `-rw-r--r--` und Besitzer `root`. Beide Verzeichnisse gehören `swarmblock`, Modus
`drwx------`. **Hat `master.pub` den Modus `600`, kann der Enforcer es nicht lesen.** Das passiert bei einer restriktiven umask.
Behebe es mit `sudo chmod 0644 /etc/swarmblock/master.pub`.

Wird das Token abgelehnt, ist es bereits benutzt, abgelaufen oder stammt von einem anderen Master. Erzeuge ein neues Token und
wiederhole diesen Schritt. Bis zur Freigabe meldet der Master `401`, und der Daemon protokolliert es.

## enforcer.toml

Lege `/etc/swarmblock/enforcer.toml` an. Der Enforcer prüft, dass die Datei root oder seinem eigenen Benutzer gehört und nicht von
Gruppe oder anderen beschreibbar ist.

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
sudo grep -E '^(zone_id|client_id|peer_uid|dry_run)' /etc/swarmblock/enforcer.toml
```

Ersetze die Platzhalter, bevor du den Block ausführst:

- `<client-id>`: die ID aus der Registrierung.
- `<master-ip>`: die IP-Adresse des Masters als IP-Literal. Hostnamen werden abgelehnt, weil der Enforcer kein DNS hat. Diese
  Adresse wird nie gesperrt.
- `192.0.2.0/24`: deine eigenen Netze (wie in `client.toml`, oder die Zeile entfernen).

Erwartete Ausgabe: vier Zeilen mit deinen Werten; `dry_run = true` und die numerische `peer_uid`.

**Der Client startet im Dry-Run.** Er berechnet die Sperrliste und protokolliert sie, schreibt aber keine Firewall-Regel. Schalte den
Dry-Run aus, wenn der Client echte Sperren setzen soll: `dry_run = false` in `enforcer.toml`, danach Enforcer und Daemon neu starten
(Abschnitt „Dienste starten“).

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
| `state_dir` | `/var/lib/swarmblock-enforcer` | Sperren und Rollback-Schutz. |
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

Die Tabelle des Enforcers in nftables ist `inet swarmblock` mit den Mengen `blocklist_v4` und `blocklist_v6`.

## Dienste starten

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service
sudo systemctl enable --now swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Erwartete Ausgabe: `active` und `active`. Hält der Daemon an, lies `sudo journalctl -u swarmblock-client.service -n 30 --no-pager`.

Der Zustand des Enforcers ist mit dem Status-Befehl abfragbar. Er läuft als Dienstbenutzer:

```sh
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Erwartete Ausgabe: `dry run: active` (oder `inactive` nach dem Ausschalten). Ohne laufenden Enforcer meldet der Befehl
`cannot reach the enforcer at /run/swarmblock/enforcer.sock`.

Nach jeder Änderung von `client.toml` oder `enforcer.toml` starte beide Dienste neu:
`sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service`.

Den Dry-Run schaltest du aus, indem du `dry_run = false` setzt:

```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Prüfung: `dry run: inactive` im Status. Die Dry-Run-Schalter des Masters und der Zone stehen in [SETUP.md](SETUP.md), Kapitel
„Betrieb“.

## Freigabe

Ein registrierter Client ist **ausstehend**, bis ein Operator ihn freigibt. Die Freigabe ist die Entscheidung, dem Client zu
vertrauen. Sie läuft auf dem Master-Host mit `swarmblockctl` (Anleitung des Masters, Abschnitt „Client registrieren und freigeben“):

```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Ohne `--trust` startet der Client mit dem Anfangsvertrauen der Zone (0,1). Erst nach der Freigabe empfängt der Daemon die
Sperrliste und die Szenarien. Ein wartender Client meldet `401` vom Master, bis du ihn freigibst.

## Szenario-Paket

Der Daemon erkennt Angriffe erst mit einem signierten Szenario-Paket. Den Normalfall liefert der Master: Sobald das Paket mit
`swarmblockctl scenario set` verteilt ist, bekommt jeder Client es über den Stream und speichert es in `/var/lib/swarmblock`. Auf dem
Client musst du nichts kopieren.

Prüfe nach der Verteilung im Journal:

```sh
sudo journalctl -u swarmblock-client.service --no-pager | grep 'received scenarios' | tail -1
```

Erwartete Ausgabe: `received scenarios count=8 version=<N>`.

Nur für den Betrieb ohne Master-Verteilung legst du ein lokal signiertes Paket ab. Den Befehl zum Signieren zeigt die Anleitung des
Masters. Kopiere das Paket mit Modus `0644` nach `/etc/swarmblock/scenarios.pkg` und setze in `client.toml`
`scenario_package = "/etc/swarmblock/scenarios.pkg"`. Auf einem Client mit `scenario_package` ist die Master-Verteilung abgeschaltet.
Entferne die Zeile, um zurückzuwechseln; der Client übernimmt dann das Paket des Masters, wenn es neuer ist. Ein Client geht nie auf
ein älteres Paket zurück.

Hat das Paket den Modus `0600` (zum Beispiel bei `umask 077`), meldet der Client `permission denied`. Setze `chmod 0644`.

## Log-Quellen

Jede Quelle nennt, was sie liest. Das Szenario benennt die Quelle mit derselben ID (`file:<pfad>`, `journald:<unit>`,
`syslog:<programm>`, `docker:<name>`, `k8s:<name>`). Ein Szenario sieht nur die Zeilen einer Quelle, die in seiner Liste `sources`
steht.

Der Daemon liest eine Logdatei **vom Ende**. Zeilen, die vor dem Start geschrieben wurden, werden nicht ausgewertet.

**Dateien.** Absolute Pfade. Der Dienstbenutzer muss die Datei lesen können: die Unit hat die Zusatzgruppen `systemd-journal` und
`adm`.

```toml
[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]
```

**journald.** systemd-Units. Zeilen, die `logger` schreibt, gehören zu keiner Unit; für Tests nimm echte Log-Zeilen oder die Quelle
`syslog`.

```toml
[sources]
journald_units = ["ssh.service", "postfix.service"]
```

**Syslog.** Ein TCP-Empfänger für entfernte Hosts, optional mit TLS. `allowed_senders` darf nicht leer sein. Setze Zertifikat und
Schlüssel gemeinsam oder keines. `tls_pq_only = true` lehnt klassische TLS-Verbindungen ab.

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

**Docker.** Braucht die Gruppe `docker` auf dem Host und die Unit `swarmblock-docker-reader.service`:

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

Jeder Container-Eintrag nennt genau einen Container (`name`) oder wählt Container über `label = "schlüssel=wert"` aus. Ein
Label-Eintrag braucht einen `source_name`. Die Szenarioquelle ist `docker:<source_name>`. Aktiviere den Leser:

```sh
sudo systemctl enable --now swarmblock-docker-reader.service
systemctl is-active swarmblock-docker-reader.service
```

Erwartete Ausgabe: `active`. Der Leser schlägt mit `216/GROUP` fehl, wenn Docker nicht installiert ist.

**Die Standard-Szenarien lesen keine Container-Logs.** Trage die Quelle in eine Kopie ein und verteile sie. Das Beispiel nimmt den
Container `nginx` in die drei HTTP-Szenarien auf. Führe es dort aus, wo `swarmblockctl` eingerichtet ist (`<repository-path>` ist
der Pfad des Quellcodes):

```sh
sed 's#"file:/var/log/nginx/access.log"#"docker:nginx", &#' <repository-path>/scenarios/default.toml > ~/scenarios.toml
swarmblockctl scenario set ~/scenarios.toml --yes
```

Erwartete Ausgabe: `scenario package version <N> set: 8 scenarios`. Das Log im Container muss das Standardformat von nginx haben.
Läuft nginx hinter einem Reverse-Proxy, steht in der ersten Spalte die Adresse des Proxys; lies dann zuerst `scenarios/README.de.md`.

**Kubernetes.** Liest die Pod-Logdateien des Knotens (CRI-Logverzeichnis):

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

Die Szenarioquelle ist `k8s:<source_name>`. Prüfe den Pfad auf deinem Knoten, bevor du diese Quelle nutzt.

Nach jeder Änderung der `client.toml` starte den Daemon neu (Abschnitt „Dienste starten“).

## Schlüssel und Zertifikate des Clients

| Element | Lebensdauer | Erneuerung |
|---|---|---|
| Client-Zertifikat | `cert_validity` des Masters, standardmäßig 7 Tage | automatisch, wenn `renew_remaining_fraction` (Standard ein Drittel) übrig ist |
| Master-Schlüssel auf dem Client (`master.pub`) | so lange wie die Master-CA | bei einer neuen CA musst du den Client neu registrieren |
| Zustand `/var/lib/swarmblock` (Schlüssel, `state.db`) | dauerhaft | nicht erneuern; ein Client, der seinen Zustand verliert, registriert sich neu |

Sichere `/etc/swarmblock` und `/var/lib/swarmblock` zusammen. Die Passphrase des Masters ist nicht auf dem Client.

## Fehlerbehebung

| Meldung oder Symptom | Ursache | Behebung |
|---|---|---|
| `unknown key <key>` (Client, Enforcer) | Schlüssel mit Tippfehler oder in der falschen Tabelle | vergleiche mit den Tabellen oben |
| `error: service user swarmblock: ... unknown user swarmblock` (Registrierung als root) | die Benutzer des Pakets fehlen | Paket neu installieren, oder `systemd-sysusers` mit der Paketdatei ausführen |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | der Enforcer läuft nicht, oder der Befehl läuft als anderer Benutzer | starte `swarmblock-enforcer.service`; führe den Status-Befehl mit `sudo -u swarmblock` aus |
| `the enforcer needs CAP_NET_ADMIN` | der Enforcer wurde ohne die Fähigkeit gestartet | starte ihn über `swarmblock-enforcer.service` |
| Enforcer startet nicht, Fehler bei `master_endpoints` | `master_endpoints` fehlt oder nennt einen Hostnamen | trage die IP-Adresse des Masters als IP-Literal ein |
| `scenario package: open ... permission denied` | die Paketdatei hat Modus `0600` | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, dann Daemon neu starten |
| `scenario package: open ... (symlinks are refused)` | der Pfad ist ein symbolischer Link | lege an den Pfad eine reguläre Datei |
| `master.pub` vorhanden, Enforcer meldet einen Fehler beim Lesen | die Datei hat Modus `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` |
| `master reachable`, dann `enforcer did not accept the addresses` und Wiederverbindungsschleife | der Enforcer fehlt | starte zuerst den Enforcer |
| HTTP `401` vom Master | der Client wartet auf die Freigabe | normal bis zur Freigabe |
| `heartbeat: /v1/heartbeat: HTTP 429` | das Ratenlimit des Masters | behebe zuerst die Schleife; das Limit gilt pro Client |
| `216/GROUP` beim Docker-Leser | Docker ist nicht installiert | installiere Docker und starte den Leser neu |
| `dry_run_unrequested` (Alarm) | der Enforcer läuft im Dry-Run, der Master hat es nicht verlangt | setze `dry_run = false` und starte den Enforcer neu |

Weitere Meldungen und Alarme: [SETUP.md](SETUP.md), Kapitel „Betrieb“ und „Fehlerbehebung“.
