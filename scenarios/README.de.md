[English](README.md) | Deutsch

# Szenarien

Der Client-Daemon (`swarmblockd`) startet nur mit einem **vom Master-Schluessel signierten
Szenario-Paket** (`scenario_package` in der Client-Konfiguration) und laedt es bei `SIGHUP` bzw.
Aenderung der Datei ohne Neustart neu. Dieses Verzeichnis enthaelt die
Standard-Szenarien (`default.toml`, Quelle) und beschreibt, wie man sie anpasst, signiert und
verteilt.

## Schnellstart

```sh
# Paket aus den Standard-Szenarien erzeugen und signieren (Passphrase des Keystores wie bei
# den anderen Master-Subcommands)
swarmblock-master scenario sign --config /etc/swarmblock/master.toml \
    --input scenarios/default.toml --output scenarios.pkg

# Paket pruefen (gleiche Regeln und Signaturpruefung wie auf dem Client)
swarmblock-master scenario verify --config /etc/swarmblock/master.toml --input scenarios.pkg
```

`sign` validiert die Eingabe mit **exakt dem Code des Clients** (Crate `swarmblock-scenario`, das auch der Client nutzt),
signiert hybrid (Ed25519 + ML-DSA-65, Kontext `swarmblock-scenario-set-v1`) mit dem
Master-Signaturschluessel, prueft das fertige Paket noch einmal wie ein Client, protokolliert
`scenario.signed` im Audit-Log (scheitert das Audit, wird keine Datei geschrieben) und schreibt die
Ausgabe atomar (Temp-Datei, fsync, `rename`; Modus 0644, das Paket ist oeffentlich pruefbar, nicht
geheim).

## Format

Die Eingabedatei enthaelt nur `[[scenario]]`-Tabellen. `version` und `issued_at` setzt das
Werkzeug als Kopf davor; steht eines davon in der Eingabe, wird sie abgelehnt.

| Feld | Pflicht | Bedeutung / Grenzen |
|---|---|---|
| `name` | ja | `[a-z0-9-]{1,64}`, eindeutig im Paket |
| `description` | ja | hoechstens 256 Zeichen, keine Steuerzeichen |
| `sources` | ja | 1 bis 16 von `journald:<unit>` (ohne `.service`), `file:<absoluter-pfad>` (ohne `..`), `syslog:<programm>`, `docker:<name>`, `k8s:<name>` (`<name>` wie Syslog-Programmname: `[A-Za-z0-9._-]{1,48}`; `docker:`/`k8s:` entsprechen `source_name` in `[sources.docker]`/`[sources.kubernetes]` des Clients und sind von `syslog:` getrennte Namensraeume; aeltere Clients lehnen Pakete mit diesen Quellarten ab) |
| `patterns` | ja | 1 bis 32 Regex je hoechstens 2048 Zeichen, siehe unten |
| `ip_field_trust` | ja | `structured` (feste Spalte/Feld) oder `free_text` (Freitext) |
| `requires_tcp_handshake` | ja | Dienst loggt erst nach abgeschlossenem TCP-Handshake |
| `protocol` | ja | `[a-z0-9-]{1,32}`, geht in die Evidence ein |
| `threshold` | ja | 1 bis 10000 Ereignisse ... |
| `window_secs` | ja | ... in 1 bis 86400 Sekunden |
| `severity` | ja | 0 bis 10 (Skala des Masters) |
| `transport` | nein | `tcp` (Standard); `udp` wird abgelehnt |
| `xff` | nein | `true`: Gruppe `xff` wird ausgewertet (nur Trusted Proxies, Client-Konfiguration) |
| `distinct_users` / `distinct_paths` | nein | 1 bis `threshold`; verlangt Gruppe `user` bzw. `path` in jedem Pattern |
| `unambiguous` | nein | Voraussetzung fuer die lokale Sofortsperre (Standard `false`) |
| `ipv6_scope` | nein | `slash64` (Standard) oder `single` |

Unbekannte Felder werden abgelehnt. Das Paket (und die Eingabe) darf hoechstens 1 MiB gross sein,
hoechstens 256 Szenarien.

### Regex

* Jedes Pattern muss mit `^` beginnen und mit `$` enden und wird als `\A(?:...)\z` kompiliert.
* Pflichtgruppe `ip`; erlaubt sind zusaetzlich `user`, `path`, `xff`. Andere Gruppennamen werden
  abgelehnt. Die IP stammt ausschliesslich aus der Gruppe `ip`.
* Groessenlimits fuer die kompilierte Regex (kein Backtracking-Risiko: Rust-`regex`).
* In TOML am besten Literal-Strings mit einfachen Anfuehrungszeichen (`'...'`) verwenden, dann sind
  Backslashes unveraendert.
* Zeilen mit `\n`, `\r`, NUL und Treffer-Felder mit Steuerzeichen verwirft der Detektor.

### Eigene Szenarien schreiben

1. Echte Logzeilen sammeln (Treffer und Nicht-Treffer).
2. Die IP-Gruppe so verankern, dass Angreifer sie nicht verschieben koennen: Variable,
   angreiferkontrollierte Teile (Benutzername, PTR-Name, Pfad, User-Agent) stehen *vor* dem festen
   Zeilenende und werden greedy gematcht, sodass die vom Dienst zuletzt geschriebene IP gilt
   (Beispiel: `Invalid user x from 1.2.3.4 port 22 from 5.6.7.8 port 4444` liefert `5.6.7.8`).
3. Schwelle und Fenster konservativ waehlen (viele Nutzer teilen sich NAT-Adressen).
4. `unambiguous = true` nur fuer wirklich eindeutige Faelle: es gilt nur zusammen mit
   `ip_field_trust = "structured"`, einer lokalen, rechtegeprueften Quelle (Datei, journald, Syslog
   ueber TLS) und ohne `X-Forwarded-For`-Aufloesung. Freitext-Zeilen koennen nie eine
   Sofortsperre ausloesen.
5. Tests ergaenzen (Vorbild: `crates/swarmblock-master/tests/scenario_pkg.rs`) und mit
   `scenario sign` validieren: Severity ueber 10, unverankerte Regex u. a. scheitern schon dort.

## Standard-Szenarien (`default.toml`)

| Name | Quelle | Schwelle / Fenster | Severity | Sofortsperre |
|---|---|---|---|---|
| `ssh-failed-password` | journald `sshd`, `ssh` | 8 / 600 s | 4 | nein |
| `ssh-invalid-user` | journald `sshd`, `ssh` | 10 / 600 s, >= 5 Benutzer | 5 | nein |
| `ssh-preauth-scan` | journald `sshd`, `ssh` | 15 / 300 s | 3 | nein |
| `http-auth-failure` | nginx/Apache-Access-Log: `POST` auf konkrete Login-Endpunkte (`/login`, `/wp-login.php`, `/xmlrpc.php`, `/api/login`, ...) mit 401/403 | 15 / 300 s | 4 | nein |
| `http-auth-flood` | wie oben | 60 / 60 s | 6 | nein (Standard); opt-in mit `unambiguous = true` |
| `http-scanner` | nginx/Apache-Access-Log: 404 auf typischen Angriffspfaden (`/.env`, `/.git`, `/phpmyadmin`, ...) | 6 / 600 s, >= 3 Pfade | 2 | nein |
| `postfix-sasl-failure` | journald `postfix`, `postfix@-` | 6 / 600 s | 5 | nein |
| `dovecot-auth-failure` | journald `dovecot` | 6 / 600 s | 4 | nein |

Hinweise:

* Die Access-Log-Szenarien erwarten das Format `combined` und die Pfade
  `/var/log/nginx/access.log`, `/var/log/apache2/access.log`, `/var/log/httpd/access_log`.
  Abweichende Pfade/Formate in einer Kopie der Datei anpassen.
* Die IP ist die erste Spalte (`$remote_addr`). Hinter einem Reverse-Proxy ist das die Proxy-Adresse:
  dort `unambiguous = true` nie setzen und ggf. eigene Szenarien mit `xff = true` und
  konfigurierten Trusted Proxies schreiben.
* `http-auth-flood` hat standardmaessig keine Sofortsperre. `unambiguous = true` nur in einer Kopie
  der Datei setzen, wenn der Webserver direkt von den Clients erreicht wird (kein Reverse-Proxy,
  Load-Balancer oder CDN davor) und Nutzer sich keine NAT-Adresse teilen.
* Die Access-Log-Patterns zaehlen nur `POST` auf exakte Pfade (optional mit Query). `$remote_user`
  darf Leerzeichen, Anfuehrungszeichen oder eine IP enthalten: Die IP kommt immer aus Spalte 1.
* SSH-, Postfix- und Dovecot-Szenarien lesen journald-Meldungen (ohne Syslog-Praefix). Wer
  `/var/log/auth.log` o. ae. liest, muss die Patterns um den Praefix erweitern.
* Private, Loopback-, CGNAT- und Link-Local-Adressen sowie die lokale Allowlist werden nie gezaehlt.

## Versionen und Rollback-Schutz

* Standardversion von `scenario sign` ist die aktuelle Unix-Zeit in Sekunden; spaetere Pakete haben
  damit automatisch eine hoehere (nicht niedrigere) Version. `--version N` setzt sie explizit.
* Der Client merkt sich die zuletzt akzeptierte Version dauerhaft (`state_dir`) und lehnt Pakete mit
  kleinerer Version ab (Rollback-Schutz); gleiche Versionen sind erlaubt. Wer einmal eine hohe
  explizite Version verteilt hat, muss spaeter mindestens diese verwenden, sonst sind neuere Pakete
  zu niedrig. Daher `--version` nur mit Bedacht einsetzen.
* Ein Paket wird nur akzeptiert, wenn Key-ID und hybride Signatur zum gepinnten Master-Schluessel
  des Clients passen. Ein Paket eines anderen Masters oder ein veraendertes Paket wird abgelehnt: beim
  Start startet der Daemon nicht, beim Reload (siehe unten) bleibt das bisherige Set aktiv.

## Verteilung auf Clients (aktuell manuell)

Der Master verteilt Szenarien noch nicht; das ist ein spaeterer Schritt. Bis dahin:

1. Paket auf den Client-Host kopieren, an den Pfad, den `scenario_package` in der Client-Konfiguration
   nennt (z. B. `/etc/swarmblock/scenarios.pkg`), z. B. mit `scp` und anschliessendem
   `install -m 0644 scenarios.pkg /etc/swarmblock/scenarios.pkg` (atomar ersetzen: erst auf
   `scenarios.pkg.new` kopieren, dann `mv`).
2. Neu laden, ohne Neustart: `systemctl reload swarmblockd` (die Unit fuehrt `kill -HUP $MAINPID`
   aus). Zusaetzlich beobachtet der Daemon das Verzeichnis der Paketdatei und laedt bei einer
   Aenderung der Datei selbst automatisch neu (Ereignisse werden etwa 1 s gebuendelt; ein
   atomares `mv` wird erkannt; ein inhaltlich unveraendertes Paket wird uebersprungen). Ein
   Neustart (`systemctl restart swarmblockd`) bleibt moeglich.
3. Ein Reload prueft das Paket wie der Start (Groesse, Key-ID, hybride Signatur, Inhalt,
   Rollback-Schutz: Version >= zuletzt akzeptierte). Schlaegt etwas fehl (kaputte Signatur,
   zu niedrige Version, ungueltige Szenarien, Datei fehlt), bleibt das bisherige Set aktiv; im
   Log steht `scenario reload rejected, keeping the current scenarios: ...` (ERROR), und
   `DaemonStatus::scenario_reload_failures` zaehlt mit. Bei Erfolg wird zuerst die persistierte
   Version angehoben, dann tauscht der Daemon die Szenarien atomar aus; im Log erscheint
   `reloaded N scenarios (version V)`.
4. Laufende Zaehler (Buckets) bleiben fuer Szenarien mit gleichem **Namen** erhalten, auch wenn
   Schwelle, Fenster oder Patterns geaendert wurden (die neuen Werte gelten ab dem naechsten
   Ereignis); Zaehler entfernter Szenarien werden verworfen, neue Szenarien starten bei null.
   Lokale Sofortsperren-Zaehler bleiben unveraendert.
5. Nicht per Reload aenderbar sind die in der Client-Konfiguration gesetzten Quellen
   (`[sources]`) und Trusted Proxies/Allowlist: ein neues Szenario kann nur Quellen nutzen, die
   der Daemon bereits liest; Konfigurationsaenderungen brauchen weiterhin einen Neustart.
6. Beim Start erscheint im Log `loaded N scenarios (version V)`; ein ungueltiges Paket verhindert
   den Start (die alte Version bleibt als Rollback-Grenze erhalten).
