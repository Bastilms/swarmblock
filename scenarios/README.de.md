[English](README.md) | Deutsch

# Szenarien

Der Client-Daemon (`swarmblock-client daemon`) startet nur mit einem **vom Master-Schlüssel signierten Szenariopaket**.
Das Paket kommt aus der Datei, die `scenario_package` in `client.toml` nennt. Ohne diese Einstellung nutzt der Client das
Paket, das der Master über den Stream schickt; es wird als `state_dir/scenarios.pkg` gespeichert. Eine konfigurierte
Datei wird ohne Neustart neu geladen, bei `SIGHUP` oder wenn sich die Datei ändert (alle 2 Sekunden geprüft).

Dieses Verzeichnis enthält die Standardszenarien (`default.toml`, die Quelle) und beschreibt, wie man sie anpasst,
signiert und verteilt.

## Schnellstart

```sh
# Standardszenarien signieren; die Passphrase des Schlüsselspeichers wird wie bei den anderen Master-Befehlen gelesen
swarmblock-master scenario sign -config /etc/swarmblock/master.toml -in scenarios/default.toml -out scenarios.pkg

# Paket mit dem Master-Schlüssel prüfen (dieselben Signatur- und Formatprüfungen wie der Client)
swarmblock-master scenario verify -config /etc/swarmblock/master.toml -in scenarios.pkg
```

| Befehl | Flags | Bedeutung |
|---|---|---|
| `scenario sign` | `-config` (Pflicht), `-in` (TOML-Quelle, Pflicht), `-out` (Paket, Pflicht), `-version` (optional) | Liest die Quelle, signiert sie und schreibt das Paket |
| `scenario verify` | `-config` (Pflicht), `-in` (Paket, Pflicht) | Prüft die hybride Signatur und den Inhalt, gibt `ok: version V, N scenarios` aus |

`swarmblock-master` ohne Argumente gibt die Hilfe aller Befehle aus. `-version` ist optional und wird unter „Versionen“
erklärt.

`sign` liest die Quelle mit dem Code, den auch der Client verwendet (`internal/scenario`), signiert das Paket hybrid
(Ed25519 UND ML-DSA-65, Kontext `swarmblock-scenarios-v1`) mit dem Signaturschlüssel des Masters und schreibt die Ausgabe
atomar (temporäre Datei, Umbenennung; Modus 0644, da das Paket öffentlich prüfbar und nicht geheim ist). Vor dem
Schreiben lehnt er eine Version ab, die nicht neuer ist als die Version eines gültigen Pakets, das schon in `-out` liegt.
`sign` schreibt keinen Audit-Eintrag und prüft die neue Datei nicht noch einmal; das macht `verify`.

## Format

Die Eingabedatei enthält nur `[[scenario]]`-Tabellen. Den Kopf des Pakets (`version` und Signaturzeit) setzt das Werkzeug;
unbekannte Felder, also auch `version` und `issued_at` in der Eingabe, werden abgelehnt.

| Feld | Pflicht | Bedeutung / Grenzen |
|---|---|---|
| `name` | ja | `[a-z0-9-]{1,64}`, innerhalb des Pakets eindeutig |
| `description` | ja | höchstens 256 Zeichen, keine Steuerzeichen |
| `sources` | ja | 1 bis 16 aus `journald:<unit>` (Unit-Name, zum Beispiel `sshd`), `file:<absoluter-Pfad>` (ohne `..`), `syslog:<Programm>`, `docker:<Name>`, `k8s:<Name>`; Programm- und Containernamen entsprechen `[A-Za-z0-9._-]{1,48}`. `docker:` und `k8s:` entsprechen `source_name` in `[sources.docker]` und `[sources.kubernetes]` des Clients und sind getrennt von `syslog:`. |
| `patterns` | ja | 1 bis 32 reguläre Ausdrücke, je höchstens 2048 Zeichen, siehe unten |
| `ip_field_trust` | ja | `structured` (feste Spalte oder journald-Feld) oder `free_text` (Freitext) |
| `transport` | nein | `tcp` (Standard). Jeder andere Wert, auch `udp`, wird abgelehnt. |
| `requires_tcp_handshake` | ja | `true`: der Dienst protokolliert nur nach einem abgeschlossenen TCP-Handshake |
| `protocol` | ja | `[a-z0-9-]{1,32}`, geht in die Belege ein |
| `threshold` | ja | 1 bis 10000 Ereignisse ... |
| `window_secs` | ja | ... innerhalb von 1 bis 86400 Sekunden |
| `severity` | ja | 0 bis 10 (Skala des Masters) |
| `xff` | nein | `true`: Gruppe `xff` wird ausgewertet (nur vertrauenswürdige Proxys, Client-Konfiguration) |
| `distinct_users` / `distinct_paths` | nein | 1 bis `threshold`; erfordert die Gruppe `user` bzw. `path` in jedem Muster |
| `unambiguous` | nein | `true`: das Szenario darf die lokale Sofortsperre auslösen (Standard `false`), siehe unten |
| `ipv6_scope` | nein | `slash64` (Standard) oder `single` |

Das Paket und die Eingabe dürfen höchstens 1 MiB groß sein und höchstens 256 Szenarien enthalten.

### Reguläre Ausdrücke

* Jedes Muster beginnt mit `^` und endet mit `$`; es wird als `\A(?:...)\z` kompiliert.
* Die Gruppe `ip` ist Pflicht. Erlaubt sind außerdem die Gruppen `user`, `path` und `xff`; andere Gruppennamen werden
  abgelehnt. Die IP stammt ausschließlich aus der Gruppe `ip`.
* Das Paket `regexp` von Go (Syntax RE2) läuft in linearer Zeit: Es gibt kein Backtracking-Risiko. Dafür fehlen
  Lookarounds und Rückwärtsreferenzen. Grenzen: 2048 Zeichen je Muster; die expandierte Größe eines Musters ist auf 256K
  Knoten begrenzt, so werden verschachtelte Wiederholungen wie `(a{1000}){1000}` abgelehnt.
* In TOML verwendet man am besten Literal-Strings mit einfachen Anführungszeichen (`'...'`); dann bleiben Backslashes
  unverändert.
* Der Detektor verwirft Zeilen mit `\n`, `\r` oder NUL, Zeilen länger als 16 KiB und Trefferfelder mit Steuerzeichen.

### Eigene Szenarien schreiben

1. Echte Logzeilen sammeln (Treffer und Nicht-Treffer).
2. Die IP-Gruppe so verankern, dass Angreifer sie nicht verschieben können: Variable, vom Angreifer beeinflussbare Teile
   (Benutzername, PTR-Name, Pfad, User-Agent) stehen *vor* dem festen Zeilenende und werden gierig gematcht, damit die
   IP gilt, die der Dienst zuletzt schreibt (Beispiel: `Invalid user x from 1.2.3.4 port 22 from 5.6.7.8 port 4444`
   ergibt `5.6.7.8`).
3. Schwellwert und Fenster vorsichtig wählen (viele Benutzer teilen sich NAT-Adressen).
4. `unambiguous = true` nur für wirklich eindeutige Fälle setzen. Der Client verhängt eine lokale Sofortsperre nur, wenn
   alles zutrifft: `requires_tcp_handshake = true`, `ip_field_trust = "structured"`, die Zeile stammt aus einer lokalen,
   rechtegeprüften Quelle (Datei, journald) und nicht aus `X-Forwarded-For`, und das Kontingent für Sofortsperren je IP
   ist nicht aufgebraucht. Freitextzeilen können nie eine Sofortsperre auslösen.
5. Tests ergänzen (Vorbild: `internal/scenario/scenario_test.go`) und mit `scenario sign` prüfen: eine Schwere über 10,
   ein nicht verankerter Regex und ähnliche Fehler scheitern dort bereits.

## Standardszenarien (`default.toml`)

| Name | Quelle | Schwellwert / Fenster | Schwere | Sofortsperre |
|---|---|---|---|---|
| `ssh-failed-password` | journald `sshd`, `ssh` | 8 / 600 s | 4 | nein |
| `ssh-invalid-user` | journald `sshd`, `ssh` | 10 / 600 s, >= 5 Benutzer | 5 | nein |
| `ssh-preauth-scan` | journald `sshd`, `ssh` | 15 / 300 s | 3 | nein |
| `http-auth-failure` | nginx/Apache-Zugriffslog: `POST` auf bestimmte Login-Endpunkte (`/login`, `/wp-login.php`, `/xmlrpc.php`, `/api/login`, ...) mit 401/403 | 15 / 300 s | 4 | nein |
| `http-auth-flood` | wie oben | 60 / 60 s | 6 | nein (Standard); mit `unambiguous = true` aktivierbar |
| `http-scanner` | nginx/Apache-Zugriffslog: 404 auf typische Angriffspfade (`/.env`, `/.git`, `/phpmyadmin`, ...) | 6 / 600 s, >= 3 Pfade | 2 | nein |
| `postfix-sasl-failure` | journald `postfix`, `postfix@-` | 6 / 600 s | 5 | nein |
| `dovecot-auth-failure` | journald `dovecot` | 6 / 600 s | 4 | nein |

Hinweise:

* Die Szenarien für das Zugriffslog erwarten das Format `combined` und die Pfade `/var/log/nginx/access.log`,
  `/var/log/apache2/access.log`, `/var/log/httpd/access_log`. Abweichende Pfade oder Formate in einer Kopie der Datei
  anpassen.
* Die IP ist die erste Spalte (`$remote_addr`). Hinter einem Reverse-Proxy ist das die Proxy-Adresse: `unambiguous = true`
  dort nie setzen. Bei Bedarf eigene Szenarien mit `xff = true` und konfigurierten vertrauenswürdigen Proxys schreiben.
* `http-auth-flood` hat standardmäßig keine Sofortsperre. `unambiguous = true` nur in einer Kopie der Datei setzen, wenn
  die Clients den Webserver direkt erreichen (kein Reverse-Proxy, Load Balancer oder CDN davor) und Benutzer keine
  NAT-Adresse teilen.
* Die Muster für das Zugriffslog zählen nur `POST` auf genaue Pfade (optional mit Abfrage). `$remote_user` darf Leerzeichen,
  Anführungszeichen oder eine IP enthalten; die IP stammt immer aus Spalte 1.
* Die Szenarien für SSH, Postfix und Dovecot lesen journald-Meldungen (ohne Syslog-Präfix). Wer `/var/log/auth.log` oder
  Ähnliches liest, muss die Muster um das Präfix erweitern.
* Private, Loopback-, CGNAT- und Link-Local-Adressen sowie die Allowlists werden nie gezählt.

## Versionen und Schutz vor Zurücksetzen

* Die Standardversion von `scenario sign` ist die aktuelle Unix-Zeit in Sekunden; ein späteres Paket bekommt so automatisch
  eine höhere Version. `-version N` setzt sie ausdrücklich.
* Der Client speichert die zuletzt akzeptierte Version in seinem Zustandsverzeichnis und lehnt ein Paket mit niedrigerer
  Version ab (Schutz vor Zurücksetzen). Eine gleiche Version wird akzeptiert. Wurde einmal eine hohe ausdrückliche Version
  verteilt, braucht jedes spätere Paket mindestens diese Version; `-version` daher nur mit Bedacht verwenden.
* Ein Paket wird nur akzeptiert, wenn seine Schlüssel-ID und die hybride Signatur zum angehefteten Master-Schlüssel des
  Clients passen. Ein Paket von einem anderen Master oder ein verändertes Paket wird abgelehnt.

## Verteilung an die Clients

1. **Durch den Master.** Die Admin-API (`PUT /api/v1/scenarios`, Rolle `admin` mit Geltungsbereich master) und
   `swarmblockctl scenario set <Datei>` nehmen eine TOML-Quelle entgegen, prüfen sie mit demselben Parser wie `scenario sign`,
   signieren sie als nächstes Paket und speichern es. Die Version ist die bisherige plus eins, `-version` ist hier also nicht
   nötig. Eine Quelle, die der Parser nicht lesen kann, wird mit der Meldung des Parsers abgelehnt; das bisherige Paket bleibt
   aktiv. `GET /api/v1/scenarios` und `swarmblockctl scenario show` zeigen Version, Zeitpunkt und Szenarionamen. Der Stream
   schickt das Paket an jeden Client ohne Einstellung `scenario_package` (einmal je Version). Der Client speichert es als
   `state_dir/scenarios.pkg` und wendet es sofort an; beim nächsten Start wird es erneut geladen. Jede Änderung wird als
   `scenarios.set` protokolliert.
2. **Als lokale Datei (der heute nutzbare Weg).** Das Paket in den Pfad kopieren, den `scenario_package` nennt, zum
   Beispiel `/etc/swarmblock/scenarios.pkg`. Zum atomaren Ersetzen zuerst nach `scenarios.pkg.new` kopieren und dann mit
   `mv` umbenennen. Die Datei darf nicht von Gruppe oder anderen beschreibbar sein; der Daemon lehnt sie sonst ab.
3. **Neu laden ohne Neustart.** `systemctl reload swarmblock-client` sendet `SIGHUP` (die Unit führt `kill -HUP
   $MAINPID` aus). Der Daemon prüft die Datei außerdem alle 2 Sekunden und lädt neu, wenn sich der Inhalt ändert.
4. Ein Neuladen prüft das Paket wie der Start: Größe, Schlüssel-ID, hybride Signatur, Inhalt und Schutz vor Zurücksetzen
   (Version nicht niedriger als die gespeicherte). Schlägt eine Prüfung fehl, bleibt die bisherige Menge aktiv, und das
   Log zeigt `scenario reload rejected, keeping the current scenarios` (ERROR). Bei Erfolg wird zuerst die gespeicherte
   Version angehoben, dann gilt die neue Menge; das Log zeigt `reloaded scenarios` mit `count` und `version`.
5. Die Quellen stehen in `[sources]` der `client.toml`; ein Neuladen ändert sie nicht. Ein Szenario für eine Quelle, die der
   Client nicht liest, trifft nie. Änderungen an der Konfiguration brauchen einen Neustart.
6. Beim Start zeigt das Log `loaded scenarios` mit `count` und `version`. Ein ungültiges konfiguriertes Paket verhindert den
   Start; das gespeicherte Paket wird genauso geprüft.
