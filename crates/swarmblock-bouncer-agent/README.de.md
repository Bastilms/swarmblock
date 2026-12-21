[English](README.md) | Deutsch

# swarmblock-bouncer-agent

Kleiner, nur lesender Hilfsdienst fuer Zielhosts ohne Remote-API:
**BSD pf (FreeBSD/OpenBSD)** und **Windows-Firewall**. Der Agent holt die
signierte Blockliste einer Zone per Pull vom Agent-Listener des Remote-Bouncers
(`swarmblock-bouncer`, TECH_STACK 2.10), prueft sie selbst und gleicht ein
lokales Backend damit ab. Er nimmt keine Daten entgegen und spricht nie mit dem
Master.

## Zwei Prozesse (Privilegientrennung, TECH_STACK 2.10 / 2.2)

```
 Remote-Bouncer  --mTLS + hybride Kanalbindung-->  run (unprivilegiert)
                                                      |  Unix-Socket, Peer-UID-Pruefung,
                                                      |  nur typisierte Werte
                                                      v
                                              apply-daemon (privilegiert) --> pf-Tabelle
```

* **`run`** (eigener Benutzer, keine Rechte am Ziel): Netz, TLS, Transport,
  Zertifikatserneuerung, Metriken. Er prueft **nichts** selbst und reicht die
  ORIGINAL signierten Snapshot-/Delta-Bytes weiter. Ein Fehler im Netzwerk- oder
  Parsercode fuehrt daher nicht zu Rechten am Zielhost.
* **`apply-daemon`** (klein, privilegiert): nimmt ueber die lokale IPC
  ausschliesslich typisierte Werte entgegen: `Forward` (Art Snapshot/Delta plus
  die unveraenderte `Signed`-Nachricht), `Endpoints` (Host-Adressen 4/16 Byte,
  hoechstens 16, nur schuetzend) und `Status`. Alles andere (unbekannte Art,
  falsche Adressgroesse, zu grosse Rahmen, Nicht-Protobuf) wird als ungueltig
  beantwortet und beruehrt das Ziel nie. Er prueft selbst: hybride
  Master-Signatur (Ed25519 + ML-DSA-65, beide gueltig) gegen den gepinnten
  Master-Schluessel, Zone, monotone Version (Rollback-Schutz ueber Neustarts),
  `valid_until`, Praefixgrenzen inkl. Admin-Ausnahme (nur mit signiertem
  `admin_wide`), Never-Block/Allowlist mit Luecken-Ausschneiden, Obergrenze
  (`limits.max_entries`, Verdraengung nach niedrigstem Score, Alarm im Log) und
  Dry-Run. An `pfctl` gelangen nur formatierte `IpNet`-Werte.
* **Vertrauensannahme `Endpoints`**: Die Adressen des Remote-Bouncers meldet der
  unprivilegierte Prozess ungeprueft. Ein kompromittierter `run`-Prozess kann
  damit nur zusaetzliche Ausnahmen erzeugen (hoechstens 16 Host-Adressen, die
  nie gesperrt werden), nie Eintraege hinzufuegen oder die Never-Block-Menge
  verkleinern. Jede Aenderung der gemeldeten Menge steht mit den Adressen im
  Log (Stufe info).
* **Never-Block bei Quellfehlern**: Interface-Adressen, Gateways und Resolver
  werden je Quelle abgeleitet; bei einem Fehler (netstat-Timeout, fehlende
  Route bei Netzflap, nicht lesbare `resolv.conf`) bleibt der letzte
  erfolgreiche Stand erhalten. Die Menge schrumpft nur durch eine erfolgreiche,
  nicht leere Ableitung oder nach 3 aufeinanderfolgenden erfolgreichen leeren
  Ergebnissen. Fehler stehen gedrosselt als Warnung im Log und als Zaehler
  `swarmblock_agent_protect_derive_failures_total` in der Metrik.
* **IPC**: Unix-Socket (Verzeichnis 0750, Socket 0660), jede Verbindung wird per
  `SO_PEERCRED`/`LOCAL_PEERCRED` gegen `ipc.peer_uid` (optional `peer_gid`)
  geprueft; fremde Peers werden ohne Antwort getrennt. Rahmen: `u32` Laenge plus
  Protobuf, Limit `ipc.max_frame_bytes` (vor der Allokation), Zeitlimits, hoechstens
  4 gleichzeitige Verbindungen (Unix-Socket und Windows-Named-Pipe gleich). Das
  Socket-Verzeichnis muss dem effektiven Benutzer gehoeren, darf kein Symlink sein
  und nicht fuer Gruppe/Andere schreibbar bzw. fuer Andere zugaenglich sein. Der
  Socket entsteht in einem privaten Unterverzeichnis (0700), erhaelt dort Modus
  0660 und wird atomar an `socket_path` umbenannt (kein `umask`, kein `chmod`
  auf den endgueltigen Pfad).
* **Getrennter Zustand**: `state_dir` (Identitaet) gehoert dem unprivilegierten
  Benutzer; `apply_state_dir` (Rollback-Zaehler, angewendete Eintraege) dem
  privilegierten Prozess und ist fuer den unprivilegierten Benutzer nicht
  schreibbar, sonst koennte ein kompromittierter `run`-Prozess den Rollback-
  Schutz zuruecksetzen. `--reset-rollback-state` gehoert nur zu `apply-daemon`.
  Beim Start muss `apply_state_dir` dem effektiven Benutzer gehoeren, Modus 0700
  haben und darf kein Symlink sein (sonst Startfehler, kein stilles `chmod`);
  es darf nicht gleich `state_dir` sein und nicht darin oder darueber liegen.
  `entries.json`, `version` und `rollback-armed` werden ohne Symlink-Folgen
  (`O_NOFOLLOW`) mit Eigentuemerpruefung gelesen; die persistierten Eintraege
  unterliegen beim Start erneut Praefixgrenzen, Never-Block, `max_wide_blocks`
  und der Obergrenze. Der `apply-daemon` laedt seine Konfiguration wie eine
  vertrauenswuerdige Datei (kein Symlink, Eigentuemer root/eigener Benutzer, nicht
  fuer Gruppe/Andere schreibbar); `backend.pfctl` muss root-eigen und nicht
  gruppen-/weltschreibbar sein, seine Elternverzeichnisse nicht weltschreibbar
  (Sticky-Bit zaehlt als sicher).

## Authentifizierung am Pull-Endpunkt (mTLS + hybride Kanalbindung)

Bouncer-Agents nutzen **kein Bearer-Token** mehr. Der Remote-Bouncer betreibt dafuer
einen eigenen Listener (`[agent_pull]`) mit einer kleinen eigenen CA. Pro
Verbindung gilt: TLS 1.3, ausschliesslich `X25519MLKEM768`, Client-Zertifikat
dieser CA **und** hybride Kanalbindung (eigenes Kontext-/Exporter-Label
`swarmblock-pull-channel-binding-v1`, getrennt von den Master-Kanaelen) gegen den
beim Enrollment registrierten hybriden Schluessel des Agents bzw. den gepinnten
Schluessel des Endpunkts. Die Bindung laeuft vor dem HTTP-Start. Bei jeder
Anfrage prueft der Remote-Bouncer erneut, dass der Agent registriert und nicht
widerrufen ist.

1. Remote-Bouncer: `swarmblock-bouncer agent token create --config <p> --name web-1 [--ttl 1h]`
   gibt ein Einmal-Token aus (Zone, CA-Fingerprint und hybride Key-ID des
   Endpunkts, Endpunkt, 256-Bit-Geheimnis; Standard 1 h, hoechstens 7 Tage).
2. Agent-Host (als der Benutzer von `run`):
   `swarmblock-bouncer-agent enroll --config <p> --token-file <datei|->`
   (das Token nie als Argument). Der Agent erzeugt lokal hybriden Schluessel,
   TLS-Schluessel und CSR, verbindet sich ohne Zertifikat (CA per Fingerprint,
   Endpunkt per Key-ID gepinnt), beweist den Schluesselbesitz (Kontext
   `swarmblock-agent-enroll-v1`: Token, CSR, Schluessel, TLS-Exporter) und
   erhaelt sein Zertifikat. Ergebnis: `state_dir/identity.bin` (0600, atomar).
3. Danach nur noch Pull per mTLS + Kanalbindung. Die Zertifikate sind kurzlebig
   (`agent_pull.cert_validity_secs`, Standard 7 Tage) und werden erneuert, wenn
   weniger als `pull.renew_remaining_fraction` (Standard ein Drittel) uebrig ist
   (`POST /v1/agent/renew`, Proof `swarmblock-agent-renew-v1` ueber CSR-Hash und
   Exporter, neuer TLS-Schluessel, gleicher hybrider Schluessel). Ist das
   Zertifikat abgelaufen, ist Erneuerung nicht mehr moeglich (neu enrollen).
4. Widerruf: `swarmblock-bouncer agent revoke --config <p> <id|name>`,
   Liste: `swarmblock-bouncer agent list --config <p>`. Der Widerruf wirkt sofort
   (auch auf offene Verbindungen), ohne Neustart des Daemons.

## Ablauf

1. **Abruf** (`run`): `GET /v1/snapshot` beim Start, bei Luecke in der Delta-Kette
   und alle `snapshot_refresh_secs`; sonst `GET /v1/deltas?from=<Version des
   apply-daemon>`. Antworten werden gestreamt mit hartem Limit
   (`max_response_bytes`) gelesen; Timeouts; bei Fehlern exponentielles Backoff
   mit Jitter. Keine Proxys, keine Weiterleitungen, nur die gepinnte CA.
2. **Pruefung und Anwenden** (`apply-daemon`) wie oben. Ungueltiges wird
   verworfen, der letzte gueltige Stand bleibt bis zu seinem `valid_until`
   aktiv; danach ist die Sollmenge leer und alle eigenen Eintraege werden
   entfernt.
3. **Never-Block automatisch** (zusaetzlich zu `never_block`/`allowlist` und den
   eingebauten reservierten Bereichen): eigene Interface-IPs, Default-Gateway,
   DNS-Resolver und der Endpunkt des Remote-Bouncers (IP-Literal aus der
   Konfiguration; aufgeloeste Adressen meldet `run` als Host-Adressen, sie
   koennen nur schuetzen). Die Ableitung wird bei jedem Durchlauf erneuert:
   Linux `/proc/net/route` + `/proc/net/ipv6_route`, FreeBSD/OpenBSD
   `netstat -rn`, Resolver aus `/etc/resolv.conf`; Windows: `route print`
   (nicht ausgefuehrt), Resolver dort in `never_block` eintragen.
4. **Ablauf und Bereinigung**: Der `apply-daemon` persistiert die durchgesetzte
   Menge mit `expires_at` je Eintrag und `valid_until` der Liste
   (`apply_state_dir/entries.json`, 0600). Er entfernt abgelaufene Eintraege im
   Intervall `interval_secs` selbst, auch wenn der Remote-Bouncer nicht erreichbar
   ist. Beim Start gleicht er das Ziel mit dieser Menge ab: abgelaufene und
   verwaiste Eintraege verschwinden; ohne persistierten Stand (oder nach
   `valid_until`) wird die eigene Tabelle geleert, bis eine gueltige Liste
   eintrifft. Faellt der Prozess ohne Wiederanlauf aus, bleiben Eintraege bis zum
   naechsten Lauf bestehen (TECH_STACK 2.10, bekannte Einschraenkung).
5. **Dry-Run** (`dry_run = true`, nur lokal): keine neuen Eintraege,
   Entfernungen laufen weiter, "would block" im Log. Setzt der Remote-Bouncer
   selbst Dry-Run, liefert er keine neuen Sperreintraege aus.
6. **Metrik und Alarm "Bouncer nicht synchron"** (TECH_STACK 2.7): optional
   `[metrics] textfile` (Prometheus-Textformat fuer den Textfile-Collector des
   node_exporter, jeder Durchlauf atomar neu): `swarmblock_agent_in_sync`
   (0 = Alarm), `..._last_successful_pull_timestamp_seconds`,
   `..._last_successful_sync_timestamp_seconds`, `..._sync_failing`,
   `..._list_state`, `..._list_version`, `..._entries`, `..._evicted_entries`,
   `..._dry_run`. Nicht synchron: kein erfolgreicher Abruf seit
   max(3 x `interval_secs`, 120 s), letzter Zielabgleich fehlgeschlagen, keine
   gueltige Liste oder `apply-daemon` nicht erreichbar; zusaetzlich eine
   Log-Zeile `ALARM: bouncer agent not in sync`. Der Remote-Bouncer exportiert je
   Agent `swarmblock_bouncer_agent_last_pull_timestamp_seconds{agent,name}`
   (Alarm: `time() - metric > X`).

## Installation und Konfiguration

Binary bauen: `cargo build --release -p swarmblock-bouncer-agent`. Aufruf:

```
swarmblock-bouncer-agent enroll       --config /usr/local/etc/swarmblock/bouncer-agent.toml --token-file -
swarmblock-bouncer-agent apply-daemon --config /usr/local/etc/swarmblock/bouncer-agent.toml
swarmblock-bouncer-agent run          --config /usr/local/etc/swarmblock/bouncer-agent.toml
```

Beispiel: [`examples/bouncer-agent.toml`](examples/bouncer-agent.toml).
Unbekannte Felder werden abgelehnt (die frueheren `pull.token_file`,
`pull.ca_file`, `pull.server_cert_sha256` entfallen). Dateien:

| Datei | Anforderung (Unix) |
|---|---|
| `state_dir/identity.bin` | Identitaet nach `enroll` (Schluessel!), kein Symlink, Eigentuemer root/eigener Benutzer, Modus 0600 |
| `master_public_key_file` | `HybridPublicKey::to_bytes` (wie `master.pub` beim Client), kein Symlink, nicht fuer Gruppe/Andere schreibbar |
| `state_dir` | unprivilegierter Benutzer, wird mit 0700 angelegt |
| `apply_state_dir` | privilegierter Prozess, 0700; fuer den unprivilegierten Benutzer nicht schreibbar |
| `ipc.socket_path` | Verzeichnis 0750 (Gruppe des unprivilegierten Benutzers), Eigentuemer = Benutzer des Prozesses, Socket 0660 |

Unter Windows entfallen die Unix-Rechtepruefungen; Schluessel und Verzeichnisse
sind ueber ACLs auf SYSTEM/Administratoren bzw. das Dienstkonto zu beschraenken.

### pf (FreeBSD/OpenBSD)

`backend.type = "pf"`: verwaltet ausschliesslich die eigene Tabelle
(`table`, Standard `swarmblock`) mit `/sbin/pfctl` (absoluter Pfad, geleerte
Umgebung, keine Shell, Adressen ueber stdin):

* Lesen: `pfctl -t swarmblock -T show` (fehlende Tabelle = leer)
* Abgleich: `pfctl -t swarmblock -T replace -f -` (atomar, nur bei Aenderung)
* Dry-Run: nur `pfctl -t swarmblock -T delete -f -`

Die Regel, die die Tabelle nutzt, liegt beim Administrator, z. B. in
`/etc/pf.conf`:

```
table <swarmblock> persist
block in quick from <swarmblock>
```

FreeBSD, zwei `rc.d`-Skripte aus `packaging/freebsd/` nach
`/usr/local/etc/rc.d/` (Modus 755), in `/etc/rc.conf`:

```
swarmblock_bouncer_agent_apply_enable="YES"   # privilegiert
swarmblock_bouncer_agent_enable="YES"         # unprivilegiert (REQUIRE: ..._apply)
```

Benutzer und Rechte (Empfehlung):

* `_swarmblock_agent` (eigener Benutzer/Gruppe) fuer `run`: Schreibrecht nur auf
  `state_dir`; seine UID steht als `ipc.peer_uid` in der Konfiguration.
* `_swarmblock_apply` fuer `apply-daemon` (Standard im Skript: root). Das
  Schreiben der Tabelle braucht Zugriff auf `/dev/pf`; per `devfs.rules` kann er
  der Gruppe des Benutzers gegeben werden (siehe Kopf des Skripts). **Hinweis:**
  `/dev/pf`-Zugriff erlaubt alle pf-Operationen, nicht nur die eigene Tabelle.
  Die Einschraenkung auf die eigene Tabelle laesst sich nur ueber einen
  `doas`-Wrapper erreichen, z. B. in `/usr/local/etc/doas.conf`
  `permit nopass _swarmblock_apply cmd /sbin/pfctl args -t swarmblock -T show`
  (je Aktion eine Regel) mit einem Wrapper-Skript als `backend.pfctl`; das ist
  hier **nicht umgesetzt** und nicht getestet.
* Socket-Verzeichnis (`/var/run/swarmblock-bouncer-agent`): Eigentuemer
  `_swarmblock_apply`, Gruppe `_swarmblock_agent`, Modus 0750.

### Windows-Firewall

`backend.type = "windows_firewall"`: Sammelregeln `swarmblock-in-0000`,
`swarmblock-in-0001`, ... (und `swarmblock-out-NNNN` bei
`directions = ["outbound"]`), Aktion Block, Gruppe `swarmblock`, mit je
hoechstens 200 `RemoteAddress`-Eintraegen. Nur Regeln mit genau diesem
Namensschema **und** der Gruppe `swarmblock` gelten als eigen (Regeln mit
Schema-Namen ohne diese Gruppe werden nicht angefasst und als Warnung gemeldet;
unbekannte `RemoteAddress`-Werte in eigenen Regeln werden protokolliert und beim
naechsten Schreiben ersetzt). Aufruf von `powershell.exe` mit
`-EncodedCommand`, geleerter Umgebung, festen Vorlagen; variabel sind nur
Regelnamen und formatierte `IpNet`-Adressen. Der `apply-daemon` muss als
Administrator/SYSTEM laufen.

IPC unter Windows: `src/ipc.rs` enthaelt eine Named-Pipe-Variante
(`ipc.socket_path = '\\.\pipe\swarmblock-bouncer-agent'`, keine Remote-Clients,
erste Instanz). Sie ist **nur skizziert** (kompiliert nur unter Windows, nicht
ausgefuehrt). Eine eigene ACL und damit die Peer-Pruefung gibt es dort nicht
(sie braucht `unsafe` bzw. Windows-Crates); es gilt die Standard-ACL des
erzeugenden Dienstkontos, ein nicht administrativer Client kann daher
voraussichtlich nicht schreiben. Die Privilegientrennung ist unter Windows
deshalb **nicht wirksam umgesetzt**. Dienste: z. B. mit WinSW zwei Dienste
(`apply-daemon` als SYSTEM/eingeschraenktes Konto mit Firewall-Rechten, `run` als
Dienstkonto ohne Firewall-Rechte).

## Tests und Plattformen

`cargo test -p swarmblock-bouncer-agent` (Linux):

* `tests/privsep.rs`: Agent mit Quellen-Attrappe, lokaler und echter IPC
  (Unix-Socket): Snapshot/Delta/Luecke, manipulierte/fremd signierte/falsche
  Zone/abgelaufene/Rollback-Nachrichten werden im privilegierten Prozess
  verworfen, Rollback-Schutz nach Neustart, Dry-Run, Never-Block/Allowlist,
  abgeleitete Schutzadressen (Testdateien fuer Gateway/Resolver), Obergrenze,
  `expires_at`-Bereinigung ohne neue Liste, Abgleich/Verwaiste beim Start,
  Peer-Credentials, nur typisierte Werte (falsche Art, Adressgroesse, Anzahl,
  Nicht-Protobuf, uebergrosser Rahmen).
* Parser fuer `/proc/net/route`, `netstat -rn`, `route print`, `resolv.conf`.
* Metrik-Text und Alarm-Logik, Konfiguration, pf-Kommandos und
  Windows-Regelaufteilung ueber eine `Exec`-Attrappe.
* Enrollment, mTLS + Kanalbindung (fremder Schluessel, widerrufener Agent,
  abgelaufenes Zertifikat, Erneuerung, nur `X25519MLKEM768`) gegen den echten
  Listener: `crates/swarmblock-bouncer/tests/agent_pull.rs`.

**Nur Linux getestet; nicht ausgefuehrt:** `pfctl` und `powershell.exe` selbst,
`netstat -rn`/`route print` auf echten Systemen, FreeBSD-`LOCAL_PEERCRED`,
der Windows-Pfad (`cfg(windows)`, Named Pipe), `rc.d`-Start und die
FreeBSD-/Windows-Builds. Plattformspezifisches ist mit `cfg(unix)` bzw.
`cfg(windows)` gekapselt. `aws-lc-rs` braucht auf diesen Zielen einen
C-Compiler und CMake.

## Bekannte Grenzen

* Windows: keine wirksame Privilegientrennung (siehe oben).
* pf: Rechte nur auf die eigene Tabelle sind nur ueber einen nicht
  mitgelieferten `doas`-Wrapper erreichbar; `/dev/pf` gibt sonst alle pf-Rechte.
* Der Pull-Listener der Agents ist ein eigener Port (`[agent_pull]`), getrennt
  vom Token-Endpunkt `[pull]` (die Kanalbindung muss vor HTTP erfolgen).
* Nach `enroll` zeigt `pull.url` auf den Endpunkt des Tokens; der Host muss in
  den `server_names` des Remote-Bouncers stehen, sonst scheitert die
  Zertifikatspruefung.
