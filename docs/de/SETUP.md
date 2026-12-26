[English](../en/SETUP.md) | Deutsch

# swarmblock – Einrichtungsanleitung (Referenz)

> **Neue Einrichtung, kein Upgrade.** Die Go-Version aktualisiert die Rust-Version (0.1.2) nicht. Eine Go-Installation ist
> eine neue Einrichtung: neue Schlüssel, neue Datenbank, und jeder Client und Bouncer registriert sich neu. Übernimm nichts
> aus einer Rust-Installation (Schlüssel, Datenbank, `swarmblockd`-Konfiguration).

Diese Seite ist die Referenz: Überblick, Befehle und Schlüssel, die für alle Installationen gleich sind. Die Schritt-für-Schritt-
Anleitungen stehen in den Dokumenten unten. Kopiere die Befehle in der angegebenen Reihenfolge. Werte in spitzen Klammern wie
`<master-host>` musst du vor dem Befehl durch deine eigenen Werte ersetzen. Schlüssel und Standardwerte stammen aus dem Code:
`internal/master/config.go`, `internal/client/config.go`, `internal/enforce/config.go`, `internal/bouncer/config.go` und die
Befehlshilfe in `cmd/*/main.go`. Wie die Teile zusammenarbeiten, erklärt [ARCHITECTURE.md](ARCHITECTURE.md).

Inhalt:

1. [Überblick](#1-überblick)
2. [swarmblockctl](#2-swarmblockctl)
3. [Benutzer und Rollen](#3-benutzer-und-rollen)
4. [Zone, Policy und Enrollment-Token](#4-zone-policy-und-enrollment-token)
5. [Client](#5-client)
6. [Szenarien](#6-szenarien)
7. [Testangriff](#7-testangriff)
8. [Betrieb](#8-betrieb)
9. [Bouncer](#9-bouncer)
10. [Peering, Community-Master, Access-Master](#10-peering-community-master-access-master)
11. [Schlüssel der master.toml](#11-schlüssel-der-mastertoml)
12. [Fehlerbehebung](#12-fehlerbehebung)
Anhang: [A. Aus dem Quellcode bauen](#a-aus-dem-quellcode-bauen), [B. Client-Pakete aus dem Quellcode](#b-client-pakete-aus-dem-quellcode),
[C. Private Registry](#c-private-registry), [D. Nginx-Panel (nicht nötig)](#d-nginx-panel-nicht-nötig)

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
 Remote-Bouncer (Kapitel 9) ----- 7443 / 7444 -----------------┘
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

### 1.3 Welche Anleitung brauchst du

| Ich richte ein | Anleitung |
|---|---|
| den Master mit Docker Compose und Webpanel | [MASTER-DOCKER.md](MASTER-DOCKER.md) (Schnellstart: [QUICKSTART.md](QUICKSTART.md)) |
| den Master als systemd-Dienst auf einem Linux-Host | [MASTER-SERVICE.md](MASTER-SERVICE.md) |
| einen Client auf einem Linux-Host (Daemon, Enforcer) | [CLIENT.md](CLIENT.md) |
| einen Remote-Bouncer, einen Bouncer-Agenten (FreeBSD, Windows) | Kapitel 9 |
| Peering, Community-Master oder Access-Master | Kapitel 10 |

Eine Master-Anleitung wählst du einmal. Die Befehle auf dem Master stehen nur in dieser Anleitung; diese Referenz verweist dorthin.

### 1.4 Checkliste

Die Reihenfolge für eine neue Installation:

- [ ] Master einrichten: [MASTER-DOCKER.md](MASTER-DOCKER.md) oder [MASTER-SERVICE.md](MASTER-SERVICE.md), bis `master running`.
- [ ] `swarmblockctl` einrichten (Kapitel 2) und den ersten Panel-Benutzer anlegen (Kapitel 3).
- [ ] Zone anlegen und Policy prüfen (Kapitel 4).
- [ ] Szenario-Paket verteilen (Kapitel 6).
- [ ] Client einrichten: [CLIENT.md](CLIENT.md) oder [QUICKSTART.md](QUICKSTART.md), Schritte 5 bis 8.
- [ ] Client freigeben (Kapitel 4.4).
- [ ] Testangriff (Kapitel 7), dann Betrieb (Kapitel 8).
- [ ] Bouncer (Kapitel 9), Peering (Kapitel 10), nur wenn du sie brauchst.
- [ ] Fehlerbehebung (Kapitel 12), wenn etwas nicht der erwarteten Ausgabe entspricht.

### 1.5 Voraussetzungen

- **Betriebssystem:** Linux für Master und Client. Der Client läuft auf FreeBSD und Windows über den Bouncer-Agenten (Kapitel 9),
  nicht als Client-Daemon.
- **Architektur:** x86_64 oder aarch64 (arm64) für die Pakete und Images.
- **Firewall:** nftables für das Standard-Backend des Clients. Die Backends iptables/ipset und ufw brauchen weitere Werkzeuge
  (Kapitel 5 und [CLIENT.md](CLIENT.md)).
- **Zeit:** Die Uhren aller Rechner müssen synchron sein (NTP oder chrony). Signale, die älter als `signal_window` (standardmäßig
  10 Minuten) sind, werden abgelehnt. Prüfe mit `timedatectl status` und suche nach `System clock synchronized: yes`.
- **Wer braucht root:** Installation, Registrierung (`swarmblock-client enroll` als root) und Firewall. Daemon, Master und Bouncer
  laufen unter ihren eigenen Benutzern.

---

## 2. swarmblockctl

`swarmblockctl` ist die Admin-CLI. Sie spricht die Admin-API des Masters an. Du brauchst sie auf der Arbeitsstation, die den Master
verwaltet, und oft ist diese Station der Master-Host selbst.

### 2.1 Installation und ctl.toml

Das Paket installierst du aus dem Repository, wie in [CLIENT.md](CLIENT.md), Abschnitt „Paket-Repository einrichten“:

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
swarmblockctl --help | head -n 1
```

Erwartete Ausgabe: `usage: swarmblockctl [options] <command> [arguments] [options]`.

Das erste API-Token erzeugt der Master selbst; die Befehle dafür stehen in der Master-Anleitung (Docker: „Erstes API-Token“, Service: „swarmblockctl und API-Token“).
Speichere das Token auf der Arbeitsstation mit Modus 0600 und trage die Verbindung in `ctl.toml` ein.


`swarmblockctl` liest standardmäßig `~/.config/swarmblock/ctl.toml`. Schlüssel: `url`, `ca` und `token_file`. Lege die Datei an:

```sh
cat > ~/.config/swarmblock/ctl.toml <<'TOML'
url = "https://master.example.org:8443"
token_file = "/home/<user>/.config/swarmblock/admin.token"
# ca = "/home/<user>/.config/swarmblock/admin.crt"   # nur, wenn das Zertifikat nicht von einer öffentlichen CA stammt
TOML
```

Ersetze `<user>` durch deinen Benutzernamen und die URL durch die Adresse des Admin-Listeners (Schlüssel `admin_listen` in der Master-Anleitung). Ohne Zertifikat (nur Loopback)
nutze `url = "http://127.0.0.1:8443"`. `url` muss für jede andere Adresse `https://` sein.

Prüfe die Verbindung:

```sh
swarmblockctl zone list; echo "exit=$?"
```

Erwartete Ausgabe: die Kopfzeile `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` (darunter Zonen, oder allein, wenn noch keine Zone
existiert) und `exit=0`.

Ohne die Datei des Arbeitsplatzes funktioniert dieselbe Prüfung mit Flags, hier mit dem Token aus der Master-Anleitung und dem Zertifikat des Admin-Listeners:

```sh
swarmblockctl --url https://master.example.org:8443 --ca ~/.config/swarmblock/admin.crt --token-file ~/.config/swarmblock/admin.token zone list
```

Nur bei `admin_listen` auf Loopback (`127.0.0.1:8443`, Klartext) ist die URL `http://127.0.0.1:8443`.

Die Flags sind `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` und `--yes`. Hilfe zu den Befehlen:

```sh
swarmblockctl --help
```

Die Hilfe listet jeden Befehl. Zerstörerische Befehle fragen nach. `--yes` überspringt die Frage; nutze es nur in getesteten Skripten.

### 2.2 Befehlshilfe und Flags

Die Flags sind `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` und `--yes`. Hilfe zu den Befehlen:

```sh
swarmblockctl --help
```

Die Hilfe listet jeden Befehl. Zerstörerische Befehle fragen nach. `--yes` überspringt die Frage; nutze es nur in getesteten Skripten.

---

## 3. Benutzer und Rollen

### 3.1 Erster Panel-Benutzer und Zwei-Faktor-Code

Den ersten Benutzer legst du nach dem ersten Login mit dem Bootstrap-Token an. Die Master-Anleitung zeigt die Stelle im Ablauf.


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
- Rollen und Scopes: Abschnitt 3.2.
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
öffentlichen CA stammt. Schreibende Anfragen brauchen den Header `Origin`; er muss in `admin_allowed_origins` stehen, sonst antwortet der Master mit `403`. Für die tägliche Arbeit nutze den Browser fürs Panel (Master-Anleitung), nicht diesen Befehl.

Sobald der Benutzer funktioniert, widerrufe das Bootstrap-Token, damit nur noch persönliche Anmeldungen bleiben:

```sh
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` ist der Wert der Spalte `TOKEN-ID` in der Liste (ohne das Präfix `swbt1.`). Bestätige die Frage mit `y`.

### 3.2 Rollen und Scopes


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

Nutze dasselbe Passwort-Datei-Verfahren wie in 3.1. Das Entfernen eines Benutzers beendet seine Sitzungen. Das Deaktivieren auch.


---

## 4. Zone, Policy und Enrollment-Token


Eine Zone ist eine Gruppe von Clients, die gemeinsam abstimmen. Clients in einer Zone sehen dieselben Sperren. Nutze eine Zone pro
Sicherheitsbereich. Die Zonen-ID ist `[a-z0-9-]`; `master` und `global` sind reserviert.

### 4.1 Zone anlegen


```sh
swarmblockctl zone create default
swarmblockctl zone list
```

Erwartete Ausgabe des ersten Befehls: `zone 'default' created`. Die Liste zeigt die Zone mit `DRY-RUN false` und `VERSION 0`. Eine
Zone wird mit der Standard-Policy angelegt. Um mit einer eigenen Policy zu starten, gib eine Datei an:
`swarmblockctl zone create default --policy policy.json`.

### 4.2 Die Standard-Policy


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
| `scenarios` | die acht Szenarien des Standardpakets, Gewicht 1 (Tabelle in 6.1) | Gewicht und Abklingen jedes Szenarios |
| `trust.initial_trust` | `0.1` | Vertrauen eines neuen Clients |
| `max_trust` | `0.9` | höchstes Vertrauen, das ein Client erreichen kann |
| `new_client_trust_threshold` | `0.3` | mindestens ein Client muss dieses Vertrauen haben |
| `allow_single_client` | `false` | Sperren mit einem Client sind erlaubt, wenn `true` (4.3) |

Szenario-Namen müssen in der Policy existieren. Ein Signal mit einem Szenario-Namen, den die Policy nicht kennt, wird abgelehnt.
Die Szenario-Namen des Standardpakets (Kapitel 6) und die Namen der Policy müssen übereinstimmen; die Standard-Policy kennt alle acht Namen des Standardpakets (Tabelle in 6.1).

**Wann entsteht eine Sperre?** Der Master sperrt eine Adresse, wenn alle vier Bedingungen erfüllt sind:

1. Die Punktzahl der Adresse ist mindestens `t_local` (3).
2. Mindestens `k` verschiedene Clients haben sie gesehen. `k` ist 1 bei weniger als 5 aktiven Clients, 2 bei 5 bis 19 und 3 bei
   20 oder mehr.
3. Die erste und die letzte Beobachtung der Adresse liegen mindestens 300 Sekunden auseinander.
4. Mindestens ein Client, der sie gemeldet hat, hat ein Vertrauen von mindestens 0,3.

**Zonen mit weniger als 5 Clients.** Automatische Sperren einer solchen Zone werden nie an Peers oder die Community weitergegeben:
Bei `k = 1` kann ein einziger Client sie allein auslösen (ADR-0012). Manuelle Sperren sind von `k` nicht betroffen: Eine enge
manuelle Sperre geht an Peers mit `send_enabled` als Einzelquelle-Entscheidung (ADR-0016), eine admin-weite Sperre wird nie
weitergegeben. Um automatische Sperren aus einer kleineren Zone zu teilen, setze `k = 2` in der ersten Stufe von `k_tiers`
(`{"min_clients": 0, "k": 2}`); dann müssen zwei Clients eine Adresse melden, bevor sie gesperrt wird, auch lokal. Ändere den
Wert wie in 4.3: Policy lesen, ändern, wieder setzen.

Die Punktzahl ist die Summe über die Clients von `min(Ereignisse, per_client_cap) × Vertrauen`. Die Ereignisse eines Clients zählen
höchstens 3 pro 5 Minuten und Szenario und klingen mit der Halbwertszeit des Szenarios ab. Mit den Standardwerten gilt:

- Ein Client kann höchstens `2 × 0,9 = 1,8` beitragen. **Ein einzelner Client erreicht mit der Standard-Policy nie 3.**
- Zwei Clients mit Vertrauen 0,9, die beide die Adresse melden, erreichen `3,6`, und die Sperre entsteht nach 5 Minuten Beobachtung.
- Clients, die mit dem Anfangsvertrauen 0,1 starten, tragen nur je `0,2` bei. Ihr Vertrauen steigt nur langsam durch Bestätigungen.
  Eine neue Zone sperrt daher lange nicht, außer du gibst die Clients bei der Freigabe mit höherem Startvertrauen frei.

Setze das Startvertrauen jedes Clients bei der Freigabe (4.4), zum Beispiel `--trust 0.9`.

### 4.3 Ein Client: `allow_single_client`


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
Client mindestens zwei Ausbrüche von Ereignissen im Abstand von 5 Minuten. Kapitel 7 tut genau das.

Behalte die Ein-Client-Policy nur, solange du einen Client hast. Stelle die Standard-Policy wieder her, sobald der zweite Client
freigegeben ist: `swarmblockctl zone policy set default policy.json` mit der ursprünglichen Datei.

Prüfe, dass die Policy gespeichert ist:

```sh
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap)"'
```

Erwartete Ausgabe: die beiden Zeilen mit den Werten, die du gesetzt hast.

### 4.4 Enrollment-Token und Freigabe


Ein Client braucht ein einmaliges Token, um sich zu registrieren. Ein Operator erzeugt es für eine Zone. Die Zone muss vorher existieren (4.1).

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Erwartete Ausgabe: eine Zeile `token is valid once; transfer it to the host out-of-band`, danach eine Zeile, die mit `swbe1.`
beginnt. Kopiere nur die Zeile `swbe1.`. Nutze `--kind bouncer` für einen Remote-Bouncer (Kapitel 9). `--ttl` beträgt höchstens
sieben Tage (`15m`, `1h`, `7d`).

- Das Token ist einmal gültig und bis zum Ablauf seiner Zeit.
- Das Token enthält den `enroll_public_endpoint` des Masters, die Zone und die Art. Clients prüfen das Server-Zertifikat gegen den
  Host dieses Endpunkts.
- Übertrage es außerhalb des Systems: sichere Kopie, Passwort-Manager oder verschlüsselte Nachricht. Nie in Ticket oder Chat.
- Speichere es auf dem Client in einer Datei mit Modus 0600 und lösche sie nach der Registrierung ([CLIENT.md](CLIENT.md), Abschnitt „Registrierung“).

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

## 5. Client

Die Installation und Konfiguration des Clients stehen in [CLIENT.md](CLIENT.md): Paket-Repository, `client.toml`, Registrierung,
`enforcer.toml`, Dienste, Freigabe, Log-Quellen und die Schlüsseltabellen. Die Freigabe führst du mit `swarmblockctl` aus (Kapitel
4.4). Die Schritte 5 bis 8 des [Schnellstarts](QUICKSTART.md) zeigen den ganzen Weg.

---

## 6. Szenarien

Ein Szenario beschreibt eine Art Angriff: welche Logzeilen ihn zeigen, welche Adresse sie nennen und wie oft er geschehen muss.
Clients erkennen mit den Szenarien. Der Master bewertet die Erkennungen mit den Gewichten der Zonen-Policy (Kapitel 4.2). Beide müssen
dieselben Namen nutzen.

Die Standardszenarien stehen in `scenarios/default.toml` im Repository. Szenarien werden als **signiertes Paket** ausgeliefert:
der Master signiert die Quelle mit seinem Signierschlüssel, und jeder Client prüft die Signatur, bevor er das Paket nutzt.
Unsignierte oder veränderte Pakete werden abgelehnt.

### 6.1 Szenario-Namen und Gewichte der Standard-Policy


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

Die Policy enthält außerdem `http-exploit` (Gewicht 2, Halbwertszeit 7200 s, Scope `slash64`) und `ssh-bruteforce` (Gewicht 1, Halbwertszeit 3600 s, Scope `single`). Kapitel 7 nutzt diese beiden Namen für seine Test-Szenarien.

### 6.2 Eigenes Szenario schreiben


Lege eine Quelldatei mit `[[scenario]]`-Tabellen an. In der Quelle sind nur diese Tabellen erlaubt. `version` und `issued_at` setzt der
Signierbefehl; eine Quelle, die sie enthält, wird abgelehnt. Die Felder (aus `internal/scenario/scenario.go`):

| Feld | Pflicht | Bedeutung |
|---|---|---|
| `name` | ja | `[a-z0-9-]`, eindeutig im Paket. **Es muss ein Szenario der Zonen-Policy sein** (6.1). |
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

### 6.3 Paket auf die Clients bringen


Der Master verteilt das Paket an alle Clients: `swarmblockctl scenario set` nimmt eine TOML-Quelle (6.2), der Master signiert sie mit einer neuen Version (der Unix-Zeit) und sendet sie über den Stream an die Clients. Der Befehl fragt nach, `--yes` überspringt die Frage. Das Werkzeug lehnt eine Datei ab, die einem anderen Benutzer gehört als dem, der es ausführt.

```sh
cd <repository-path>
swarmblockctl scenario set scenarios/default.toml --yes
swarmblockctl scenario show
```

Erwartete Ausgabe: `scenario package version <N> set: 8 scenarios`, danach `version: <N>`, `issued:` und die Zeile `scenarios:` mit den acht Namen aus 6.1.

Die Panel-Seite „Szenarien“ macht dasselbe für eine TOML-Quelle, die eingefügt oder aus einer Datei geladen wird (Rolle admin).

Ein Client ohne `scenario_package` in `client.toml` übernimmt das Paket und speichert es. Prüfe es auf dem Client ([CLIENT.md](CLIENT.md), Abschnitt „Szenario-Paket“).

### 6.4 Eigenes lokales Paket


Ein lokales Paket brauchst du nur, wenn ein Client ohne Master-Verteilung arbeiten soll. Die Schritte: Quelldatei (6.2), Signieren (Master-Anleitung, Abschnitt „Szenario-Paket“), Kopieren auf den Client (Modus 0644 nach `/etc/swarmblock/scenarios.pkg`) und `scenario_package = "/etc/swarmblock/scenarios.pkg"` in `client.toml`.

Solange `scenario_package` gesetzt ist, ignoriert der Client die Pakete des Masters. Um zurückzuwechseln, entferne die Zeile und starte den Client neu. Er übernimmt dann das Paket des Masters, wenn es neuer ist als das lokale, denn ein Client geht nie auf ein älteres Paket zurück. Ist es älter, führe `scenario set` noch einmal aus: Jedes Hochladen bekommt die aktuelle Zeit als Version.


Das Signieren mit dem Master-Schlüssel erfolgt auf dem Master-Host. Die Befehle dafür stehen in der Master-Anleitung
([MASTER-DOCKER.md](MASTER-DOCKER.md), Abschnitt „Szenario-Paket verteilen“, oder [MASTER-SERVICE.md](MASTER-SERVICE.md), Abschnitt
„Szenario-Paket“).

---

## 7. Testangriff


Dieses Kapitel testet den ganzen Pfad auf einem Client: eine Logzeile, die Erkennung, das Signal, die Bewertung, die Entscheidung und die
Regel in nftables. Es nutzt nur eine Logdatei, die du selbst beschreibst. Niemand wird angegriffen.

Es gibt zwei Tests. Test A ist eine **sofortige lokale Sperre**: der Client sperrt von selbst, die Policy des Masters spielt keine Rolle.
Test B ist eine **Score-Sperre**: der Master entscheidet, was die Test-Policy aus 7.3 braucht. Mache zuerst Test A; er ist die kleinste
Prüfung des Enforcer-Pfads. Der Smoke-Test in `scripts/smoke-inside.sh` macht dasselbe wie Test A.

**Die Test-Adresse.** Nimm eine öffentliche IPv4-Adresse, die du kontrollierst oder die niemand braucht, und die **nicht** im eingebauten
Nie-sperren-Satz liegt. Private, Loopback-, Link-Local-, CGNAT-, Multicast-, reservierte und Dokumentationsbereiche (zum Beispiel
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) werden nie gesperrt. Die Liste steht in `internal/netset/netset.go` (ADR-0016).
In den folgenden Befehlen ist `<test-ip>` diese Adresse.

**Die Reihenfolge zählt.** Der Daemon liest eine Logdatei vom Ende. Zeilen, die geschrieben wurden, bevor der Daemon startete, werden
nicht ausgewertet. Starte immer zuerst den Daemon und schreibe dann die Angriffszeilen.

### 7.1 Test-Szenario verteilen (auf dem Arbeitsplatz)


Das Test-Szenario heißt `ssh-bruteforce`, das die Standard-Policy kennt (6.1). Seine Quelle hat ein Muster: eine Zeile `FAILED login from <Adresse>` in der Test-Logdatei. Lege die Quelle auf dem Arbeitsplatz an:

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

Erwartete Ausgabe: `scenario package version <N> set: 1 scenarios` und `scenarios: ssh-bruteforce`. Das Test-Paket ersetzt die acht Standardszenarien auf allen Clients. Stelle nach dem Test das Standardpaket wieder her (7.9).

### 7.2 Test-Logdatei und Quelle (auf dem Client-Host)


```sh
sudo touch /var/log/swarmblock-test.log
sudo chmod 0644 /var/log/swarmblock-test.log
```

Füge die Datei zu `[sources]` in `/etc/swarmblock/client.toml` hinzu. Die journald-Zeile aus [CLIENT.md](CLIENT.md) darf bleiben:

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
folgt in 7.4). Bis zur Freigabe meldet der Daemon HTTP `401` vom Master; das ist erwartet.

### 7.3 Test-Policy


Die Standard-Policy braucht einen vertrauenswürdigen Client und fünf Minuten Beobachtung, und sie sperrt nie einen einzelnen Client. Die
Test-Policy ändert vier Werte. Jede Änderung ist für Test B nötig; dieselben Werte nutzt der End-to-End-Test des Masters
`internal/e2e/detection_test.go`.

| Schlüssel | Standard | Test | Grund |
|---|---|---|---|
| `allow_single_client` | `false` | `true` | ein Client darf sperren |
| `per_client_cap` | `2` | `4` | ein Client erreicht `0,9 × 4 = 3,6`, mindestens `t_local` (3) |
| `trust.initial_trust` | `0.1` | `0.9` | ein neuer Client zählt voll |
| `min_span_secs` | `300` | `0` | keine fünf Minuten Spanne nötig |

Sichere zuerst die Standard-Policy, damit du sie zurücksetzen kannst (7.9). Dann erzeuge die Test-Policy:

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

Die Freigabe in 7.4 gibt dem Client ebenfalls Vertrauen 0,9, daher hängt der Test nicht von `initial_trust` ab.

### 7.4 Client freigeben


Die Zone und der Client stammen aus den Kapiteln 4 und 5. Der Client ist bis jetzt ausstehend. Gib ihn mit Vertrauen 0,9 frei:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Erwartete Ausgabe: `client '<client-id>' approved (blocks: cut 0, lifted 0, kept 0, failed 0)`.

### 7.5 Test A: sofortige lokale Sperre (ohne Policy-Änderung)


Der Client sperrt selbst, wenn ein Szenario `unambiguous` ist, sein Adressfeld strukturiert ist und die Quelle eine lokale, rechtegeprüfte
Datei ist. Der Smoke-Test nutzt diesen Pfad mit dem Namen `http-exploit`, den die Standard-Policy kennt. Die Policy spielt hier keine
Rolle. Verteile stattdessen eine Quelle mit diesem Szenario wie in 7.1:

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

Verteile das Paket mit `swarmblockctl scenario set` (7.1) und setze vorher `dry_run = false` (7.6). Schreibe dann eine Zeile:

```sh
echo "Exploit <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null
sleep 20
sudo nft list set inet swarmblock blocklist_v4
```

Erwartete Ausgabe: die Menge mit dem Element `<test-ip>`. Dafür braucht es `dry_run = false` in `enforcer.toml` (7.6). Mit Dry-Run
steht die Adresse in der Liste, aber es wird keine Regel geschrieben. Test A prüft, dass der Enforcer wirklich eine Regel schreibt.
Verteile für Test B das Paket aus 7.1 erneut, bevor du weitermachst.

### 7.6 Enforcer im Dry-Run, dann nicht mehr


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

Erwartete Ausgabe: mindestens eine Zeile mit `blocklist_v4` in der Tabelle `swarmblock`. Ist die Menge leer, prüfe die Alarme (8.2)
und das Log des Enforcers: `journalctl -u swarmblock-enforcer.service -n 30 --no-pager`.

### 7.7 Test B: Score-Sperre


Nutze die Test-Policy (7.3) und den freigegebenen Client (7.4). Die Score-Sperre braucht die Ereignisse von zwei Ausbrüchen in zwei
verschiedenen Fünf-Minuten-Intervallen, weil ein Client höchstens 3 Ereignisse pro Intervall und Adresse zählt (4.2). Sende den ersten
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

Die Entscheidung steht auch in der Liste des Clients. Mit `dry_run = false` (7.6) erscheint die Regel in
`nft list set inet swarmblock blocklist_v4`.

### 7.8 Ergebnis


- Test A ist bestanden, wenn `<test-ip>` nach einer Zeile in `blocklist_v4` steht.
- Test B ist bestanden, wenn `decision list` die Sperre zeigt und mit `dry_run = false` die Regel in nftables steht.

Beide Tests verwenden nur `<test-ip>`; die Entscheidungen laufen nach ihrer Lebensdauer ab (zuerst eine Stunde).

### 7.9 Aufräumen


Entferne die Test-Sperre, stelle Policy und Pakete wieder her und entferne die Test-Quelle. Jeder Schritt ist ein Befehl:

```sh
swarmblockctl decision list --zone default
swarmblockctl decision remove <decision-id> --zone default --yes
swarmblockctl zone policy set default policy-standard.json --yes
```

Nimm die Entscheidungs-ID aus der ersten Spalte. `policy-standard.json` ist die Datei, die du in 7.3 gesichert hast.

Auf dem Client: setze `dry_run = true` wieder, wenn du noch keine Sperren willst, entferne die Zeile `files = ["/var/log/swarmblock-test.log"]`
aus `[sources]` in `client.toml`, verteile das Standardpaket erneut (6.3) und lösche die Testdateien:

```sh
sudo sed -i 's/^dry_run = false/dry_run = true/' /etc/swarmblock/enforcer.toml
sudo rm -f /var/log/swarmblock-test.log
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Entferne die Test-Quelle auf dem Arbeitsplatz: `rm -f ~/test-scenario.toml`.

---

## 8. Betrieb

### 8.1 Status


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

### 8.2 Alarme


Der Master meldet einen Alarm, wenn etwas einen Operator braucht. Jeder Alarm steht im Audit-Log mit der Aktion `alarm.<name>`. Lies sie
mit `swarmblockctl audit --limit 50`. Die Tabelle nennt jeden Alarmnamen, den der Code auslöst, mit der ersten Maßnahme.

| Alarm | Bedeutung | Erste Maßnahme |
|---|---|---|
| `enforcer_unreachable` | der Enforcer eines Clients antwortet dem Daemon nicht | prüfe `swarmblock-enforcer.service` und das Socket `/run/swarmblock/enforcer.sock` auf dem Client |
| `enforcer_report_invalid` | Berichte des Enforcers werden verworfen, weil sie nicht prüfbar sind | prüfe, dass `/etc/swarmblock/master.pub` zu diesem Master gehört (sonst neu registrieren), und die Uhren |
| `enforcer_awaiting_control` | der Enforcer hat seinen ersten Kontrollrahmen noch nicht erhalten | prüfe die Verbindung des Daemons zum Master (`journalctl -u swarmblock-client.service`) |
| `enforcer_list_expired` | der Enforcer hat keine gültige Sperrliste | der Daemon erhält keine Listen: prüfe Verbindung, Netz, Uhr |
| `dry_run_unrequested` | der Enforcer läuft im Dry-Run, der Master hat es nicht verlangt | setze `dry_run = false` in `enforcer.toml` und starte den Enforcer neu, oder bestätige den Dry-Run in der Zone (8.3) |
| `enforcer_rejected` | der Enforcer hat Einträge einer Liste abgelehnt | prüfe die Limits (`[limits]`) und das Backend; lies das Log des Enforcers |
| `enforcer_sync_errors` | der Enforcer hatte Fehler beim Schreiben der Regeln | lies `journalctl -u swarmblock-enforcer.service`; meist fehlt ein nft-Werkzeug oder es ist ein Kernel-Fehler |
| `scenario_version_stale` | der Client nutzt eine andere Szenario-Version als der Master | kopiere das aktuelle Paket auf den Client (6.3) und starte den Daemon neu |
| `signal_own_client` | Signale nennen Adressen deiner eigenen aktiven Clients | ein Client sieht einen Angriff von einer Client-Adresse; prüfe `allowlist` und NAT (8.4) |
| `snapshot_truncated` | die Liste überschreitet die Limits; die Sperren mit der niedrigsten Punktzahl fehlen | reduziere die Sperren (ablaufen lassen oder Entscheidungen entfernen) oder erhöhe `max_set_entries` am Enforcer |
| `allowlist_over_cap` | die Allowlist überschreitet das Übertragungslimit und wird gekürzt | kürze die Allowlist; fasse Netze zusammen |
| `client_address_changed` | ein Client kommt von einer anderen Adresse; seine Sperren bleiben, bis ein Operator bestätigt | bestätige die neue Adresse: `client protect-address <id> --zone default --address <ip>` |
| `peer_address_changed` | der Hostname eines Peers zeigt auf neue Adressen; sie schützen nur vor neuen Sperren | beim Peer nachfragen; zum Bestätigen den Endpunkt erneut setzen: `peer update <id> --endpoint <host:port>` |
| `peer_addresses_too_many` | der Hostname eines Peers zeigt auf mehr als 16 Adressen; die Antwort wird ignoriert | den Namen mit dem Peer prüfen oder eine feste Adresse verwenden |
| `admin_wide_block_kept` | eine administrative Breitsperre lässt sich nicht an die Allowlists kürzen und bleibt | prüfe die Sperre: `decision list`, dann entfernen oder eingrenzen |
| `adjustment_failed` | ein Tagesjob konnte die Sperren nicht anpassen | lies das Audit-Log für das fehlgeschlagene Ziel |
| `known_service_pending` | eine Liste bekannter Dienste hat sich geändert und wartet auf Bestätigung | prüfen und bestätigen (8.4) |
| `known_service_refused` | eine Liste bekannter Dienste wurde abgelehnt | prüfe die URL und den Inhalt der Herstellerliste; korrigiere die Quelle |
| `known_service_failed` | eine Liste bekannter Dienste konnte nicht geladen werden | prüfe die URL, DNS und TLS vom Master-Host aus |

### 8.3 Dry-Run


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
`dry_run_unrequested` (8.2) meldet dir einen Client im Dry-Run, den der Master nicht verlangt hat.

### 8.4 Allowlists und bekannte Dienste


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

Bekannte Dienste sind Netze eines Herstellers (zum Beispiel einer Suchmaschine). Sie kommen aus den Schlüsseln `[[known_services]]` (11).
Der Master lädt die Listen über HTTPS. Eine neue oder geänderte Liste wartet als `known_service_pending`, bis ein Admin sie bestätigt:

```sh
swarmblockctl known-service list
swarmblockctl known-service confirm <name> --hash <hash>
```

Der `<hash>` ist der Fingerabdruck, den `known-service list --json` für den ausstehenden Zustand zeigt. Die Bestätigung gilt für den
Zustand, den du geprüft hast; ein anderer Zustand wird abgelehnt.

### 8.5 Adressänderungen und Schutz


Ein Client, der von einer anderen Adresse kommt, löst `client_address_changed` aus. Seine Sperren bleiben in Kraft, bis du die neue
Adresse bestätigst. Bestätige sie mit der Adresse, die du geprüft hast:

```sh
swarmblockctl client protect-address <client-id> --zone default --address <new-address>
```

`--address` muss die Adresse sein, die der Client jetzt hat. Eine andere wird abgelehnt. `client show` zeigt beide Adressen.

### 8.6 Client sperren und entsperren


Sperren pausiert einen Client; sein Status wird `suspended`.

```sh
swarmblockctl client suspend <client-id> --zone default
swarmblockctl client unsuspend <client-id> --zone default
```

`unsuspend` gibt den Client nicht wieder frei: er wechselt zu `pending`. Gib ihn erneut frei (4.4). Um einen Client endgültig zu
entfernen: `swarmblockctl client remove <client-id> --zone default --yes`.

### 8.7 Manuelle Sperren


Sperre oder erlaube eine Adresse von Hand. Der Text von `--reason` geht ins Audit-Log. Eine breite Sperre (ein Netz, nicht eine Adresse)
braucht einen Grund und wird durch `max_wide_blocks` und `max_admin_wide_ttl` begrenzt.

```sh
swarmblockctl decision block <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision allow <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision remove <decision-id> --zone default --yes
```

### 8.8 Metriken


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

### 8.9 Schlüssel und Zertifikate


| Element | Lebensdauer | Erneuerung |
|---|---|---|
| Master-CA | 10 Jahre | keine; eine neue CA bedeutet, dass sich jeder Client neu registriert |
| Master-Server-Zertifikat für Clients und Registrierung | 1 Jahr | automatisch, wenn ein Drittel der Lebensdauer übrig ist |
| Client- und Bouncer-Zertifikate | `cert_validity`, standardmäßig 7 Tage | automatisch; der Client erneuert, wenn `renew_remaining_fraction` (Standard ein Drittel) der Lebensdauer übrig ist |
| Signierte Sperrlisten | `list_validity`, standardmäßig 1 Stunde | vom Master laufend erneuert |
| Admin-Zertifikat (HTTPS) | deine Wahl | du; setze `admin_cert_file` und `admin_key_file` erneut |
| Keystore-Passphrase | läuft nicht ab | in dieser Version kein Befehl zum Ändern |

Das Master-Server-Zertifikat erneuert der Master selbst. Für das Client-Zertifikat zeigt der Enforcer-Status (8.1) den Zustand der
Verbindung.

---

## 9. Bouncer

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

Der Benutzer `swarmblock-bouncer` und das Verzeichnis `/var/lib/swarmblock-bouncer` stammen aus den Dateien
`packaging/sysusers.d/swarmblock.conf` und `packaging/tmpfiles.d/swarmblock.conf` (Anleitung des Masters oder des Clients). Die
Beispiele des Bouncers stehen in `packaging/examples/bouncer.toml` und `packaging/examples/bouncer-agent.toml`.

### 9.1 Bouncer registrieren


Erzeuge auf dem Master ein Token der Art `bouncer` (4.4). Schreibe es dann auf dem Bouncer-Host in eine nur für root lesbare Datei und
registriere als Dienstbenutzer:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# Zeile mit swbe1. in die Datei einfügen, dann:
sudo -u swarmblock-bouncer /usr/bin/swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
```

Erwartete Ausgabe: eine Zeile, die die Zone nennt (der genaue Text ist noch nicht geprüft). Ein Administrator gibt den Bouncer wie einen
Client frei (4.4). Die Freigabe ist `swarmblockctl client approve <bouncer-id> --zone default`. Ohne `--trust` bekommt der Bouncer keinen
Vertrauenswert; Bouncer haben kein Vertrauen (die API lehnt `--trust` für einen Bouncer ab).

Die Registrierung ist in dieser Anleitung nicht getestet. Der Bouncer registriert sich als Dienstbenutzer, der die Master-Schlüsseldatei nicht
selbst installieren kann. Wenn die Ausgabe der Registrierung verlangt, `master.pub` zu installieren, tu das als root mit `install -m 0644`.

### 9.2 `bouncer.toml`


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
eingebaute Nie-sperren-Satz aus 4.2 gilt immer. Beginne mit `dry_run = true`; der Bouncer sperrt dann nichts Neues, Entfernungen laufen weiter.

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `state_dir` | keiner, Pflicht | Zustand und Rollback-Schutz des Bouncers. |
| `dry_run` | `false` | keine neuen Sperren; Entfernungen laufen weiter. |
| `allowlist` | leer | CIDR-Präfixe, die nie gesperrt werden. |
| `never_block` | leer | Adressen, die nie gesperrt werden (Admin-Netze, Ausgang). |
| `sync_interval_secs` | `30` | Intervall des Abgleichs mit den Zielen. |
| `max_parts` | `1000` | Teilpräfixe aus dem Zerschneiden, insgesamt. |
| `max_wide_blocks` | `4` | Administrative Breitsperren, die der Bouncer durchsetzt. |
| `[master] url`, `addr` | keiner, Pflicht | wie beim Client ([CLIENT.md](CLIENT.md)). |
| `[master] heartbeat_interval_secs` | `15` | Heartbeat zum Master. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Wartezeit. |
| `[master] renew_remaining_fraction` | `0.3333` | Zeitpunkt der Zertifikatserneuerung. |
| `[[targets]]` | keiner | ein Block pro Ziel; siehe 9.3. |
| `[pull]` | aus | Pull-Endpunkt für Reverse-Proxys (9.4). |
| `[agent_pull]` | aus | Endpunkt für Bouncer-Agenten (9.5). |
| `[metrics] listen` | aus | Metriken des Bouncers (im Beispiel Loopback, Klartext-HTTP: `127.0.0.1:9199`). |

### 9.3 Ziele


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

### 9.4 Pull-Endpunkt für Reverse-Proxys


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

### 9.5 Bouncer-Agenten (FreeBSD und Windows)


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

## 10. Peering, Community-Master, Access-Master

Dieses Kapitel verbindet Master miteinander. Ein Peer ist ein anderer Master, der mit deinem Block-Entscheidungen über
gegenseitiges TLS austauscht. Ein Community-Master erzeugt einen Block erst, wenn mehrere unabhängige Betreiber
dasselbe Ziel melden. Ein Access-Master bedient Kleinstmaster, die keinen eigenen Betreiber haben und über ihn einer
Community beitreten. Die Kapitel 1 bis 9 kommen zuerst: dieses Kapitel benutzt die Admin-API, `swarmblockctl` und eine
Zone.

Befehle, die auf dem Master laufen (Angebot exportieren, Master-Konfiguration ändern, Neustart), stehen in der Master-Anleitung im
Abschnitt „Befehle auf dem Master ausführen“. Die Schritte hier nennen nur, was zu tun ist.

- 10.1 verbindet zwei Peers (a),
- 10.2 richtet einen Community-Master mit Sub-Mastern und Canaries ein (b),
- 10.3 richtet einen Access-Master mit seinem Portal ein (c); die OIDC-Anmeldung steht in 10.4, das Aufheben von Sperren in 10.5,
- 10.6 tritt mit einem Kleinstmaster über einen Access-Master einer Community bei (d).

Jeder Master in diesem Kapitel hat eine eigene CA und eigene Schlüssel. Kopiere `data_dir` oder den Schlüsselspeicher
nicht von einem Master auf einen anderen.


### 10.1 Zwei Peers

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

Füge die Schlüssel dieses Beispiels zur `master.toml` des Masters hinzu (Master-Anleitung); behalte deren `master_id` und `data_dir`. Ein Schlüssel,
der schon existiert, wird geändert und nicht ein zweites Mal eingetragen, denn TOML lehnt doppelte Schlüssel ab.

Starte den Master nach der Änderung neu. Die Befehle dafür stehen in der Master-Anleitung, Abschnitt „Befehle auf dem Master ausführen“.

1. **Angebot auf jeder Seite exportieren.** Das Angebot ist öffentlich. Der Befehl `peer export --out <datei>` läuft auf dem Master;
   wie du ihn startest, steht in der Master-Anleitung, Abschnitt „Befehle auf dem Master ausführen“. Exportiere nach `offer-a.json`.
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
   aktivieren. Ein neuer Peer hat den Vertrauenswert `0`, solange du `--trust-score` nicht setzt; seine Sperren zählen dann
   nichts, bis der Wert über `0` liegt.

   `accept.json` legt fest, welche Entscheidungen des Peers übernommen werden. Alles, was nicht erlaubt ist, wird
   abgelehnt: ohne `scenarios` wird keine Entscheidung übernommen, ohne `target_zones` fließt nichts hinein.
   Eine Accept-Policy mit `max_ttl_secs` unter `14400` lehnt die Entscheidungen eines Access-Masters ab, weil sie vier Stunden leben (10.3).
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
   Szenario; sie werden unter dem Pseudo-Szenario `manual` geprüft. Sie werden nur angenommen, wenn `accept.json` `manual` nennt,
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

`peer disable` und `peer remove` nehmen alle Entscheidungen zurück, die der Peer geliefert hat, und auch die, die er
erzeugt oder weitergeleitet hat und die über einen anderen Peer kamen. Ist der Peer wieder aktiv, kommen solche
weitergeleiteten Sperren erst mit der nächsten Lieferung zurück. Community-Entscheidungen sind die Ausnahme: Sie werden
nur zurückgenommen, wenn der Peer selbst sie geliefert hat.
Die Sperren, die der Peer selbst liefert, kommen nach dem erneuten Aktivieren von selbst innerhalb von höchstens 80
Sekunden zurück. Dasselbe gilt nach einer Änderung auf `--receive-mode apply`: Die bisher nur beobachteten Sperren des
Peers werden zurückgenommen und kommen als wirksame Sperren wieder. Ebenso, wenn bei einem aktivierten Peer mit einem
Empfangsmodus außer `none` der Vertrauenswert oder die Vertrauensstufe steigt oder die Accept-Policy geändert wird: Was
zuvor abgelehnt oder mit geringerem Gewicht gezählt wurde, kommt innerhalb von höchstens 80 Sekunden zurück. Ein Master
übernimmt von einem Peer höchstens 100 neue Sperren pro Stunde. Was darüber hinausgeht, wird abgelehnt und erscheint als
`source_limit` in `peer show`.

Hinweise:

- **Wer verbindet sich.** Haben beide Master ein `peer_endpoint`, verbindet sich der Master mit der lexikografisch kleineren
  `master_id` mit dem anderen. Ein Master ohne `peer_endpoint` verbindet sich mit jedem Peer, der einen Endpunkt hat; so
  funktionieren Sub-Master, die von außen nicht erreichbar sind (siehe 10.2). Beide Seiten müssen einander importieren.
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
- **Rollen.** `peer` ist ein gewöhnlicher Master. `upstream_community` ist der Community-Master eines Sub-Masters (10.2 und
  10.6). `downstream_submaster` ist ein Sub-Master eines Community-Masters; nur diese Rolle darf Canary sein.
- **Manuelle Sperren.** Eine enge manuelle Sperre (nicht admin-weit) wird an Peers mit `send_enabled` als Einzelquelle
  weitergegeben. Dort unterstützt sie nur: Sie erhöht das Gewicht der Meldungen anderer um höchstens
  `single_source_weight` und sperrt eine Adresse nie allein, auch nicht mit `k_peer = 1`. Soll eine Adresse auf jedem Master
  gesperrt sein, setze die Sperre auf jedem Master. Admin-weite Sperren verlassen den Master nie. Wird eine geteilte Sperre
  entfernt, geht der Widerruf an die Peers.
- **Prüfung bestätigter Community-Entscheidungen.** Eine Community-Entscheidung, die Widersprüche nach ihrer Bestätigung
  anfechten, wird in `GET /api/v1/community` mit `review_needed: true` angezeigt. Sie bleibt aktiv, bis ein Administrator sie mit
  `POST /api/v1/community/decisions/{id}/withdraw` zurückzieht, mit optionalem JSON-Feld `reason` von höchstens 256 Zeichen.
  Die ID ist die `observe_id` oder `block_id` der Entscheidung aus `GET /api/v1/community`. Die Antwort ist 204 bei Erfolg,
  404 bei einer unbekannten oder abgelaufenen Entscheidung, 409, wenn sie schon zurückgezogen ist, und 403 für einen Benutzer
  ohne Admin-Rolle. Kein Beitragender verliert in diesem Fall Vertrauen.

### 10.2 Community-Master mit Sub-Mastern und Canaries


Ein Community-Master sammelt Block-Entscheidungen seiner Sub-Master (Rolle `downstream_submaster`). Er erzeugt eine
Community-Entscheidung erst, wenn mehrere unabhängige Betreiber dasselbe Ziel melden. Die Entscheidung geht zuerst als
**Observe**-Version an einen Canary-Sub-Master. Nach der Canary-Zeit wird sie als **Block**-Version an alle Sub-Master
verteilt. Ein Sub-Master hinterlegt den Community-Master als `upstream_community`; ob ein Community-Block allein wirkt,
entscheidet seine eigene Zonen-Policy (Schritt 5).

**Vor mindestens `k` unabhängigen Betreibern** (verschiedene `operator_id`-Werte) entsteht keine Community-Entscheidung.
Ein einzelner Betreiber kann nie ein Quorum bilden.

1. **Voraussetzungen**
   - Ein eigener Master für den Community-Master, mit eigenem `init` (eigene CA und eigene Schlüssel).
   - `peer_listen` und `peer_endpoint`, von den Sub-Mastern erreichbar, die einen Listener haben (siehe 10.1; ein Sub-Master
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
   canary_period = "15m"              # Beobachtungszeit vor der Freigabe, mindestens "10m" (Standard "15m")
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
   angelegt und wie in Abschnitt 8.4 verwaltet:

   ```toml
   [[known_services]]
   name = "search-crawler"
   scope = "community"                          # schützt nur den Community-Master; nicht in die Zonen-Allowlists übernommen
   urls = ["https://vendor.example.org/networks.json"]
   ```

   `urls` müssen HTTPS sein.

3. **Angebote tauschen und die Sub-Master importieren.** Vergleiche die Fingerabdrücke außerhalb des Kanals, wie in 10.1.

   - Exportiere das Angebot des Community-Masters (offline, wie in 10.1): auf dem Community-Master
     `peer export --out offer-community.json` (Master-Anleitung, Abschnitt „Befehle auf dem Master ausführen“).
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
     wie `accept.json` in 10.1). Ohne `--accept-policy` wird nichts übernommen. Nach der Beobachtungszeit schalte auf
     `apply` um: `swarmblockctl peer update community-c --receive-mode apply`.

4. **Sub-Master, die nur nach außen wählen.** Ein Sub-Master, der von außen nicht erreichbar ist, setzt weder `peer_listen`
   noch `peer_endpoint`. Er verbindet sich selbst mit dem Community-Master und empfängt die Community-Versionen über seine
   eigene Verbindung (Abfrage oder Push). Der Community-Master muss ihn nicht erreichen. Seine `master.toml` braucht nur die
   eigene `master_id`, `operator_id` und die übrigen Einstellungen aus der Master-Anleitung. Beim Import auf dem Community-Master hat der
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
     Grenze bei einer Sekunde. Halte `canary_period` unter der kürzesten Sperre der Teilnehmer (`ttl_base_secs` ihrer
     Zonenrichtlinie, Standard 1 Stunde): Ein Bericht, dessen Restlaufzeit nicht länger als die Canary-Zeit ist, wird als
     abgelaufen abgelehnt.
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
     wird nicht automatisch zurückgenommen; sie geht in die Prüfung (`review_needed`, siehe 10.1). Ein Administrator des Community-Masters nimmt eine falsche Entscheidung über die Schaltfläche **Zurückziehen** auf
     der Karte der Entscheidung in der Seite **Community** des Panels zurück (Rolle `admin`, ein Grund ist Pflicht) oder mit
     `POST /api/v1/community/decisions/{id}/withdraw`; `swarmblockctl` hat dafür keinen Befehl.
   - **Widersprüche.** Ein Widerspruch wird nur angenommen, wenn er von einem Sub-Master mit Empfangsmodus `apply`, einer
     Betreiber-ID und einem Vertrauenswert von mindestens `dispute_min_trust` kommt und vom Ursprung stammt. Automatische
     Widersprüche kommen nur von einem Sub-Master, dessen eigene Allowlist oder eigener Client getroffen wurde, und sie gehen nur an
     den Upstream-Master, der die Entscheidung gesendet hat. Sie pausieren oder nehmen nie etwas zurück. Manuelle Widersprüche
     kommen von Betreibern und haben ein eigenes Budget je Betreiber und Stunde, `dispute_max_per_hour`. Noch kein Programm sendet manuelle Widersprüche, obwohl der Community-Master sie auswertet: Kein Befehl
     und keine Schaltfläche im Panel sendet sie, daher nimmt bis dahin ein Administrator eine falsche Entscheidung wie oben beschrieben zurück.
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
   | Bestätigte Entscheidung in Prüfung | Der Administrator entscheidet mit `POST /api/v1/community/decisions/{id}/withdraw` (siehe 10.1). |

### 10.3 Access-Master mit Portal


Ein Access-Master bedient Kleinstmaster: kleine Installationen ohne eigenen Betreiber. Er hält die Konten, stellt
Registrierungstoken aus und betreibt das Portal, in dem sich Personen per E-Mail-Link oder mit OIDC registrieren und anmelden
(10.4). Er ist ein gewöhnlicher Master mit `[access] enabled = true`.

Der Access-Master hinterlegt seinen Community-Master: `community_id` nennt ihn, und `community_key_file` enthält dessen
öffentlichen Schlüssel.

1. **Den Community-Schlüssel holen.** Exportiere auf dem Community-Master das Angebot (10.2, Schritt 3) und kopiere es auf den
   Access-Master. Das Angebot enthält den öffentlichen Schlüssel als Base64 im signierten Umschlag. Dieser Befehl dekodiert ihn in
   die rohe Schlüsseldatei. Er braucht `python3`:
   ```sh
   python3 -c 'import base64, json, sys
   env = json.load(open(sys.argv[1]))
   offer = json.loads(base64.b64decode(env["payload"]))
   sys.stdout.buffer.write(base64.b64decode(offer["public_key"]))' /tmp/offer-community.json > community-c.pub
   chmod 0644 community-c.pub
   wc -c community-c.pub
   ```
   Erwartete Ausgabe: `1984 community-c.pub`. Lege die Datei im Konfigurationsverzeichnis des Access-Masters ab, unter dem Pfad aus
   `community_key_file` (Master-Anleitung). Die Datei ist binär: der öffentliche Ed25519- und der
   ML-DSA-65-Schlüssel. Ihre Schlüssel-ID ist die `key_id` des Angebots. Eine Datei anderer Länge wird beim Start abgelehnt.

2. **`[access]` und `[access.portal]` konfigurieren** in der `master.toml` des Access-Masters. Füge diese Schlüssel zur Datei aus
   der Master-Anleitung hinzu und behalte deren `master_id` und `data_dir`; ein Schlüssel, der schon existiert, wird geändert, nicht ein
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
   - Das Portal braucht `smtp` oder mindestens einen Anbieter `[[access.portal.oidc]]` (10.4). Ohne eines von beiden startet der
     Master nicht.
   - Mit `enabled = false` in `[access.portal]` läuft der Access-Master ohne Portal. Kleinstmaster können trotzdem mit einem
     Token beitreten, das ein Administrator ausstellt (Schritt 3).
   - `trusted_proxies` nennt die Reverse-Proxys vor dem Portal (Adressen oder Präfixe). Nur deren `X-Forwarded-For` benennt den
     Client; anderen Peers wird nie vertraut.
   - `disposable_domains_file` (optional) nennt eine Datei mit Wegwerf-Domains, die abgelehnt werden.

   Geheimnisdateien (`password_file`, `client_secret_file`) und die Community-Schlüsseldatei werden nur gelesen, wenn es reguläre
   Dateien ohne symbolischen Link sind, die dem Benutzer gehören, der den Master ausführt, oder root. Geheimnisdateien dürfen keine
   Rechte für Gruppe oder andere haben, etwa Modus `0600`.

   Starte den Master neu und prüfe das Protokoll mit den Befehlen der Master-Anleitung (Abschnitt „Start“ und „Prüfen“).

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

### 10.4 OIDC-Anmeldung am Portal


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

#### 10.4.1 Konfiguration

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
  (Grund `domain`).
- `allowed_email_domains = ["*"]` erlaubt alle Domains. Verwende das nur bei Providern, die Adressen wirklich prüfen. Bei einem
  selbst betriebenen Keycloak oder GitLab mit offener Registrierung, oder bei einer Domain, die jemand anderes registrieren kann,
  kann ein Angreifer dort `opfer@example.org` anlegen. Setze die Liste deshalb für jeden Provider einzeln.
- Das Client-Geheimnis steht nie in der Konfiguration, sondern in `client_secret_file`: eine reguläre Datei ohne Rechte für Gruppe
  oder andere, höchstens 4 KiB. Das Geheimnis landet nicht in Protokollen oder im Audit.
- Das Discovery-Dokument wird beim Start des Masters gelesen. Ein nicht erreichbarer Provider wird jede Minute erneut versucht; das
  Portal läuft solange ohne ihn, und sein Knopf wird nicht angezeigt. Nach einer erfolgreichen Discovery wird das Dokument nicht mehr
  gelesen: Starte den Master nach einer Änderung der Endpunkte des Providers neu.

#### 10.4.2 Redirect-URI beim Provider eintragen

Alle Provider nutzen einen gemeinsamen Callback-Pfad, abgeleitet von `public_url`:

```
<public_url>/oidc/callback
# Beispiel: https://portal.example.org/oidc/callback
```

Trage genau diese URI als autorisierte Redirect-URI beim Provider ein, mit demselben Schema, Host und Pfad. Die Anmeldung nutzt den
Authorization-Code-Flow mit PKCE. Das Client-Geheimnis gehört zu einer Webanwendung beim Provider.

#### 10.4.3 Was akzeptiert wird

- **Nur verifizierte E-Mail-Adressen.** Das ID-Token muss `email` und `email_verified: true` tragen. Ohne bestätigte Adresse gibt es
  keine Anmeldung (Grund `email_unverified`).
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
- **Wegwerf-Adressen** (Liste `disposable_domains_file`) werden auch bei der OIDC-Anmeldung abgelehnt (Grund `disposable`).
- **Gesperrte Identitäten** werden abgelehnt. Sowohl die E-Mail-Adresse als auch das Provider-Konto (Aussteller und Subjekt) können
  gesperrt sein (Audit-Grund `banned`).
- **Die Wartezeit nach einer Selbstlöschung** gilt auch für OIDC-Anmeldungen (Audit-Grund `cooldown`).
- **Signaturverfahren.** Das ID-Token muss mit `ES256`, `ES384`, `RS256` oder `EdDSA` signiert sein. Token mit `alg: none` und
  HMAC-Token werden abgelehnt.

#### 10.4.4 Ein Konto, zwei Anmeldewege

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

#### 10.4.5 Betrieb prüfen

- Die Anmeldeseite zeigt je einen Link für jeden bereiten Provider. Ohne bereiten Provider wird nur der E-Mail-Link angezeigt.
- Das Discovery-Dokument eines Providers lässt sich prüfen mit
  `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- Eine fehlgeschlagene Anmeldung zeigt nur eine allgemeine Meldung. Der Audit-Eintrag `access.oidc_rejected` (Feld `reason`) enthält
  die Ablehnungen einer bekannten Adresse: `banned`, `other_address`, `cooldown`, `rate_limited` und `other_subject`. Ablehnungen,
  die vor dem Bekanntwerden der Adresse passieren (zum Beispiel `email_unverified`, `domain`, `disposable` oder ein fehlgeschlagener
  Token-Austausch), werden nicht im Audit-Protokoll festgehalten.

### 10.5 Eine Sperre aufheben


Der Sperreintrag einer Adresse wird mit `swarmblockctl access unban -` aufgehoben, wie in 10.3, Schritt 5 beschrieben.

### 10.6 Kleinstmaster tritt über einen Access-Master einer Community bei


Ein Kleinstmaster ist ein gewöhnlicher Master aus den Kapiteln 1 bis 10 ohne eigenen Betreiber. Er tritt über einen Access-Master einer
Community bei (ADR-0014). Nach dem Beitritt ist der Community-Master ein Peer des Kleinstmasters mit der Rolle `upstream_community`. Ein
Master kann nur beitreten, wenn er kein Access-Master ist und keine Community-Rolle betreibt (`[community] enabled = false`).

1. **Kleinstmaster vorbereiten.** Installiere und initialisiere ihn nach einer der Master-Anleitungen (Kapitel 1.3), mit eigener `master_id` und eigener
   Admin-API (`admin_listen` und ein API-Token, für `swarmblockctl` eingerichtet wie in Kapitel 2.1). Er braucht keinen Abschnitt
   `[access]` und keinen Abschnitt `[community]`.

2. **Token vom Access-Master holen.** Das Token gehört zu einem Konto des Access-Masters (10.3, Schritt 3). Führe das auf dem
   Arbeitsplatz aus, der für den Access-Master eingerichtet ist:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   Ein Token wird einmal benutzt. Lösche die Datei nach dem Beitritt.

3. **Beitreten.** Führe den Befehl auf dem Arbeitsplatz aus, der für den Kleinstmaster eingerichtet ist (seine Admin-API steht in
   `ctl.toml`, wie in Kapitel 2.1):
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
     Wechselst du später auf `apply`, bleiben die vorher beobachteten Sperren bis zu ihrem Ablauf beobachtet; neue werden
     durchgesetzt.
   - `--accept-policy` (JSON-Datei, gleiches Format wie `accept.json` in 10.1) begrenzt, welche weitergeleiteten Vorschläge übernommen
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

## 11. Schlüssel der master.toml


Aus `internal/master/config.go`. Unbekannte Schlüssel werden abgelehnt. Dauern nehmen Go-Syntax (`10m`, `1h`) oder ganze Tage mit
`d` (`7d`).

| Schlüssel | Standard | Bedeutung |
|---|---|---|
| `master_id` | keiner, Pflicht | ID dieses Masters, `[a-z0-9-]`, 1 bis 64 Zeichen. |
| `data_dir` | keiner, Pflicht | Verzeichnis von `master.db` und der Schlüssel in `keys/`. |
| `passphrase_file` | leer | Datei mit der Keystore-Passphrase (Besitzer der Benutzer des Masters oder root, Modus 0600 oder strenger).  |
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
| `operator_id` | leer | Betreibername in Peer-Angeboten (Kapitel 10). |
| `peer_listen`, `peer_endpoint` | leer | Föderations-Listener und seine Adresse, wie Peers ihn erreichen (Kapitel 10). |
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

Block `[[known_services]]` (optional, Kapitel 8.4):

| Schlüssel | Bedeutung |
|---|---|
| `name` | `[a-z0-9-]`, eindeutig, höchstens 48 Zeichen |
| `scope` | `global` (die Einträge kommen in die Allowlist jeder Zone) oder `community` (schützt nur lokal) |
| `urls` | mindestens eine `https://`-Adresse einer Netzliste des Herstellers |

---

## 12. Fehlerbehebung

Suche die Meldung, die du siehst, in der linken Spalte. Die mittlere Spalte nennt die übliche Ursache. Die rechte Spalte sagt, was zu tun ist.
Meldungen sind so zitiert, wie die Programme sie ausgeben. Text nach `...` variiert. Meldungen des Masters stehen in der
Master-Anleitung, Abschnitt „Fehlerbehebung“.

| Meldung oder Symptom | Ursache | Behebung |
|---|---|---|
| `unknown key in <file>: <key>` (Master) oder `unknown key <key>` (Client, Enforcer) | ein Schlüssel mit Tippfehler oder in der falschen Tabelle | vergleiche mit Kapitel 11 und den Tabellen in [CLIENT.md](CLIENT.md); ein Schlüssel in der falschen Tabelle ist ebenfalls unbekannt |
| `token file: file ...: mode 644 is too permissive` (`swarmblockctl`) | die Token-Datei ist für andere lesbar | `chmod 0600 <datei>`; lege sie mit `install -m 0600` an |
| `user create ... mode 644 is too permissive` | die Passwort-Datei hat dasselbe Problem | `chmod 0600` auf die Passwort-Datei |
| `422 unprocessable: invalid policy: ... allow_single_client: max_trust * per_client_cap (1.8) must reach t_local (3)` | `allow_single_client` ist an, aber ein Client kann die Schwelle nicht erreichen | setze `per_client_cap` auf 4 (4.3) oder verzichte auf den Ein-Client-Modus |
| `307 Temporary Redirect` bei `client approve` | die Client-ID ist leer, daher fehlt der ID-Teil des Pfads | nimm die ID aus der ersten Spalte von `client list --zone default` (Kapitel 4.4) |
| `client list` zeigt nach der Registrierung keine Zeilen | das Token wurde nicht benutzt oder die Registrierung ist fehlgeschlagen | wiederhole die Registrierung ([CLIENT.md](CLIENT.md)) mit einem neuen Token; lies die Ausgabe von `enroll` |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | der Enforcer läuft nicht, oder der Befehl läuft als anderer Benutzer | starte `swarmblock-enforcer.service`; führe den Status-Befehl mit `sudo -u swarmblock` aus |
| `the enforcer needs CAP_NET_ADMIN` | der Enforcer wurde ohne die Fähigkeit gestartet | starte ihn über `swarmblock-enforcer.service` (die Unit setzt `CAP_NET_ADMIN`) |
| Enforcer startet nicht, Fehler bei `master_endpoints` | `master_endpoints` fehlt oder nennt einen Hostnamen | trage die IP-Adresse des Masters als IP-Literal ein ([CLIENT.md](CLIENT.md)) |
| `scenario package: open ... permission denied` (Client-Log) | die Paketdatei hat Modus `0600` (zum Beispiel unter `umask 077` geschrieben) | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, dann Daemon neu starten |
| `scenario package: open ... (symlinks are refused)` | der Pfad ist ein symbolischer Link | lege an den Pfad eine reguläre Datei |
| `master.pub` vorhanden, Enforcer meldet einen Fehler beim Lesen des Schlüssels | die Datei hat Modus `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` ([CLIENT.md](CLIENT.md)) |
| Client-Log: `master reachable`, dann `enforcer did not accept the addresses` und eine Schleife zum Wiederverbinden | der Enforcer fehlt, daher kann der Daemon die Adressen des Masters nicht schützen | starte zuerst den Enforcer ([CLIENT.md](CLIENT.md), Abschnitt „Dienste starten“) |
| Client-Log: `heartbeat: /v1/heartbeat: HTTP 429` | das Ratenlimit des Masters für Heartbeats; es folgt auf eine Wiederverbindungsschleife | behebe zuerst die Schleife; das Limit gilt pro Client (`[limits]`) |
| Client-Log: wiederholt HTTP `401` vom Master | der Client wartet auf die Freigabe | normal bis zur Freigabe (4.4) |
| `refused: unknown scenario` (oder Grund `unknown` im Audit-Log) | der Szenario-Name steht nicht in der Zonen-Policy | benenne das Szenario um oder nimm den Namen in die Policy auf (Kapitel 6.1) |
| `decision list` ist nach dem zweiten Ausbruch leer | die Policy: die Punktzahl liegt unter `t_local`, das Vertrauen unter 0,3, die Spanne unter `min_span_secs`, oder die Zone hat mehr als einen Client mit `k` über eins | prüfe die vier Bedingungen aus 4.2 mit `zone policy get` und `client list` |
| `alarm` in `client list` (Spalte ALARM) | ein offener Alarm | lies Kapitel 8.2 zum Namen in `audit`; die erste Maßnahme steht in der Tabelle |
| `enforcer_unreachable`, `enforcer_list_expired` | der Enforcer oder die Verbindung zum Master ist unterbrochen | prüfe `systemctl status` beider Dienste und das Netz zu Port 7443 |
| `dry_run_unrequested` | der Enforcer des Clients läuft im Dry-Run, der Master hat es nicht verlangt | setze `dry_run = false` in `enforcer.toml`, starte den Enforcer neu (Kapitel 8.3) |
| `known_service_failed` | die Herstellerliste kann nicht gelesen werden | prüfe die URL vom Master-Host aus mit `curl -I` (Kapitel 8.4) |
| `docker-reader`: `216/GROUP` | Docker ist nicht installiert, daher gibt es die Gruppe `docker` nicht | installiere Docker und starte den Leser dann neu ([CLIENT.md](CLIENT.md)) |
| `swarmblockctl`-TLS-Fehler oder Ablehnung wegen `X25519MLKEM768` | der Admin-Server verhandelt keinen Post-Quanten-Schlüsselaustausch | nutze den aktuellen, aus Go gebauten Server; der Client lehnt klassisches TLS absichtlich ab |

---

## 13. PostgreSQL und ein Standby-Master

Im großen Modus speichert der Master seine Daten in PostgreSQL. Zwei Master-Instanzen können sich eine Datenbank teilen:
Der Leader erledigt alles, und der Standby wartet, bis der Leader weg ist. Helfer, die Clients parallel bedienen, sind
noch nicht gebaut (siehe 13.6). Deshalb hat nur der Leader offene Ports.

### 13.1 Voraussetzungen

- PostgreSQL 18 mit OpenSSL 3.5 oder neuer. Der Server bietet nur den hybriden Schlüsselaustausch `X25519MLKEM768` über
  TLS 1.3 an.
- Ein Serverzertifikat mit einem ECDSA-Schlüssel. Go und OpenSSL sind sich bei ML-DSA-Zertifikaten für den Server noch
  nicht einig ([ADR-0028](../adr/0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)). Deshalb bleibt diese
  eine Ausnahme von der ML-DSA-Regel, bis beide Seiten es unterstützen.
- Ein Linux-Server: Der Master setzt `client_connection_check_interval` auf jeder Session, das braucht `POLLRDHUP`.
- Verbinde den Master direkt mit PostgreSQL. Ein Connection-Pooler im Transaktionsmodus (PgBouncer) funktioniert nicht,
  weil der Master Session-Locks auf seiner Verbindung hält.

Server-Einstellungen (getestet mit `postgres:18-trixie`):

```
ssl = on
ssl_cert_file = 'server.pem'
ssl_key_file = 'server.key'
ssl_groups = 'X25519MLKEM768'
ssl_min_protocol_version = 'TLSv1.3'
```

Serverzertifikat (der Name im Zertifikat muss der Hostname im DSN sein):

```
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=db.example.org" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -sha256 \
  -extfile ext.cnf -out server.pem    # ext.cnf: subjectAltName=DNS:db.example.org
```

Lege eine leere Datenbank für swarmblock an, zum Beispiel mit `CREATE DATABASE swarmblock OWNER swarmblock;`. Die Rolle
`swarmblock` ist dann Besitzerin der Datenbank.

### 13.2 Konfiguration

In der `master.toml`:

```toml
[postgres]
dsn_file = "/etc/swarmblock/postgres.dsn"    # Verbindungszeichenfolge mit Passwort, Modus 0600
ca_file  = "/etc/swarmblock/postgres-ca.pem" # CA des Serverzertifikats; nötig für einen Host, der nicht lokal ist
```

Die DSN-Datei enthält eine Zeile, zum Beispiel `postgres://swarmblock:PASSWORT@db.example.org:5432/swarmblock`. Ein Host,
der nicht lokal ist, wird nur über TLS 1.3 mit `X25519MLKEM768` angenommen. Ohne `ca_file` wird so ein Host abgelehnt,
mit einer Fehlermeldung, die `ca_file` nennt. Ein lokaler Socket oder eine Loopback-Adresse funktioniert ohne `ca_file`. Eine Loopback-Adresse ohne TLS verlangt
SCRAM-Passwort-Authentifizierung, damit ein anderer lokaler Benutzer, der den Port übernimmt, das Passwort nicht im
Klartext bekommt; ein Unix-Socket bleibt bei der Peer-Authentifizierung.
Ohne Abschnitt `[postgres]` nutzt der Master wie bisher SQLite. Das Passwort erscheint nie in einer Fehlermeldung oder
einer Logzeile.

### 13.3 Init und Schlüssel

1. Auf dem ersten Host: `swarmblock-master init -config master.toml`. Der Befehl öffnet die Datenbank, erzeugt die CA und
   den Signierschlüssel und bindet die Datenbank an den Signierschlüssel. Eine schon initialisierte Datenbank wird
   abgelehnt.
2. Kopiere genau zwei Dateien aus `data_dir/keys` des ersten Hosts in dasselbe Verzeichnis auf dem Standby-Host:
   `keys/ca.key` und `keys/signing.key`, Modus 0600. Kopiere nicht das ganze Verzeichnis. Die anderen Schlüssel (der
   TOTP-Schlüssel des Panels, der Access-Root-Schlüssel und der Community-Link-Schlüssel) entstehen später und liegen in
   der Datenbank, verschlüsselt mit der Passphrase. Eine Übernahme findet sie dort.
3. Beide Hosts nutzen dieselbe Passphrase, in `passphrase_file` oder im systemd-Credential. Ohne sie kann der Standby die
   Schlüssel nicht öffnen.
4. Die Datenbank enthält auch die verschlüsselten Einträge. Wer die Datenbank lesen kann, kann offline Passphrasen dagegen
   ausprobieren. Nimm deshalb eine zufällige Passphrase, zum Beispiel aus `openssl rand -base64 32`, und schütze
   Datenbank-Backups wie die Schlüsseldateien.

### 13.4 Start, Standby und Umschalten

Starte `swarmblock-master run -config master.toml` auf beiden Hosts:

- Die erste Instanz nimmt den Leader-Lock (ein Session-Advisory-Lock von PostgreSQL), migriert die Datenbank und bedient
  Anfragen.
- Die andere Instanz schreibt `standby: another master holds the leader lock` ins Log und wartet. Sie öffnet keinen
  Listener, startet keinen Job und migriert nicht. Sie versucht es alle 2 Sekunden erneut.
- Wenn der Leader aufhört, geht der Lock mit seiner Datenbank-Session. Stirbt der Host des Leaders, ohne die Verbindung zu
  schließen, merkt der Server das nach etwa 9 Sekunden über TCP-Keepalives. Die Keepalives sind auf jeder Session des
  Masters gesetzt, nicht nur auf dem Lock.
- Der Standby nimmt den Lock, erhöht die Leader-Epoche und startet den Dienst.
- Ein Leader, der den Lock verliert (zum Beispiel nach einem Neustart der Datenbank oder einem Netzabbruch), beendet
  seine Listener und Jobs sofort, schreibt nichts mehr und endet mit einem Fehler. systemd startet ihn nach 5 Sekunden neu
  (`Restart=on-failure` in der Unit), Docker startet ihn neu (`restart: unless-stopped` in der Compose-Datei). Er kommt als
  Standby wieder.
- Jeder Schreibvorgang, der Daten ändert, prüft die Epoche nach dem Schreib-Lock. Ein Leader, der abgeschnitten war, kann
  Daten deshalb nicht mehr ändern. Vier Zeitstempel-Aktualisierungen (letzte Sicht von Clients und Sitzungen, letzte Nutzung
  von API-Tokens, letzte Anmeldung von Benutzern) prüfen sie nicht; ein abgeschnittener Leader kann diese Werte noch setzen,
  das schadet nicht.

Bekannte Grenze: Eine Transaktion, die auf dem toten Host im Leerlauf ist, beenden die Keepalives. Ein Statement, das auf
dem toten Host noch läuft, endet, sobald die Keepalives den Host für tot erklärt haben und der Server die Verbindung prüft
(alle 2 Sekunden, `client_connection_check_interval`). Das braucht einen Linux-Server; sonst wartet der Standby bis zum
Statement-Timeout (30 Sekunden). Gemessen einmal am 25. Dezember 2026 mit PostgreSQL 18.7 in einem eigenen Container: Der
Lock ging 5,8 Sekunden nach dem Netzabbruch an den Standby, ohne die Einstellung nach 25,8 Sekunden.

Getestet am 25. Dezember 2026 mit zwei `swarmblock-master`-Prozessen in Containern auf PostgreSQL 18, mit einem
Panel-Benutzer und einem angemeldeten Client:

| Ereignis | Zeit bis der Standby antwortet |
|---|---|
| Leader mit `kill -9` beendet | etwa 0,4 s |
| Leader vom Netz getrennt, während eine Schreibtransaktion offen ist | etwa 11 s |

Nach dem Kill war der angemeldete Client etwa 1 s nach der Übernahme wieder am neuen Leader. Nach dem Netzabbruch war er
etwa 22 s nach dem Abbruch wieder da: Das Erkennen der verlorenen Verbindung dauert beim Client etwa 10 s. Der Client
behielt seine Identität, eine neue Anmeldung war nicht nötig. Der Panel-Benutzer, der auf dem ersten Leader angelegt wurde,
meldete sich nach der Übernahme mit seinem TOTP-Code am Standby an.

Signale im Speicher gehen bei einer Übernahme verloren, wie bei einem Neustart. Aktive Sperren liegen in der Datenbank und
bleiben.

### 13.5 Clients und Offline-Befehle

Nur der Leader hat offene Ports (`client_listen`, `enroll_listen`, die Admin-API). Der Standby schließt sie, deshalb wird
eine Verbindung zu ihm abgelehnt.

- Nutze einen Namen für beide Master: einen DNS-Eintrag mit einer Adresse je Master. Trage diesen Namen in `[master] url`
  und `addr` der `client.toml` ein und in `enroll_public_endpoint`. Der Name muss in `server_names` stehen. Ein Client
  probiert die Adressen nacheinander: Lehnt der Standby ab, geht er zum Leader weiter. Wir haben das mit beiden Adressen im
  Namen getestet.
- Trage in der `enforcer.toml` die IP-Adresse jedes Masters in `master_endpoints` ein. Host-Namen werden dort abgelehnt.
  Steht die Adresse eines Masters nicht in `master_endpoints`, schützt der Enforcer sie erst nach seiner Ratenbegrenzung von
  einer Minute. Bis dahin steht die Warnung `master protection: enforcer did not accept the addresses` im Log.
- Ist kein Master erreichbar, hat der Name keine erreichbare Adresse. Der Client versucht es mit wachsenden Wartezeiten,
  bis zu 60 Sekunden.

`swarmblock-master token create` und `api-token create` funktionieren mit derselben `master.toml`, während der Leader läuft.
Sie migrieren nicht: Eine Datenbank mit ausstehenden Migrationen wird abgelehnt.

### 13.6 Noch nicht möglich

- Helfer, die Clients parallel bedienen. Ein Leader bedient alle Clients.
- Eine bestehende SQLite-Datenbank nach PostgreSQL verschieben. Beginne mit einer leeren PostgreSQL-Datenbank.
- Zurück von PostgreSQL zu SQLite.

## Anhang

### A. Aus dem Quellcode bauen

Voraussetzungen auf dem Build-Host: `git`, `make`, Docker (oder Colima). Go wird auf dem Host nicht gebraucht, weil das
Makefile es im Image `golang:1.27.5-trixie` ausführt.

```sh
git clone --branch <branch> <repository-url> swarmblock
cd swarmblock
make check
make build
```

Ersetze `<branch>` durch den Branch, den du baust, und `<repository-url>` durch die Repository-URL. `make check` führt `gofmt`,
`go vet` und die Tests aus; erwartet ist für jedes Paket `ok`, und keine Zeile beginnt mit `FAIL`. `make build` schreibt die
statischen Binaries für die Docker-Host-Plattform nach `dist/bin/`: `swarmblock-master`, `swarmblock-client`, `swarmblock-bouncer` und
`swarmblockctl`.

Die Installation der Binaries auf dem Master-Host steht in der Master-Anleitung, auf dem Client-Host in [CLIENT.md](CLIENT.md).
Auf einem Admin-Rechner installierst du `swarmblockctl` aus den Paketen (Kapitel 2.1).

Für ein eigenes Container-Image des Masters: `make images` (siehe `packaging/README.md`).

### B. Client-Pakete aus dem Quellcode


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
`make client-packages-repo-test` durchläuft den Weg aus [CLIENT.md](CLIENT.md) vollständig in Containern: eine lokale Forgejo mit dem Test-Besitzer
und Token, Gäste mit Debian 12, Ubuntu 24.04 und Rocky Linux 9 mit systemd, die Installation mit den Befehlen dieser Anleitung,
einen geänderten Index oder ein geändertes Paket, die abgelehnt werden müssen, die Aktualisierung und die Entfernung. Er braucht
Docker, lädt die Gast-Images nach, falls sie fehlen, und dauert mehrere Minuten.


### C. Private Registry

Die Registry in [CLIENT.md](CLIENT.md) ist öffentlich. Zwei Fälle weichen ab.

- Dein eigenes Forgejo verwendet ein Zertifikat einer eigenen Zertifizierungsstelle (CA). Installiere dieses CA-Zertifikat
  zuerst. Auf Debian und Ubuntu kopierst du es nach `/usr/local/share/ca-certificates/` (Dateiname endet auf `.crt`) und führst
  `sudo update-ca-certificates` aus. Auf Rocky, Alma und RHEL kopierst du es nach `/etc/pki/ca-trust/source/anchors/` und führst
  `sudo update-ca-trust` aus.
- Dein Forgejo hat private Pakete. Ohne Token antwortet die Registry dann mit `401` oder `404`. Erstelle ein persönliches
  Zugriffs-Token mit dem Recht `read:package`. Schreibe es nicht in eine Befehlszeile, denn es landet dann in der Shell-Historie.

Debian und Ubuntu:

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

Rocky, Alma und RHEL: öffne `/etc/yum.repos.d/swarmblock.repo` mit `sudoedit` und füge im Abschnitt `[swarmblock]` die Zeilen
`username=<user>` und `password=<token>` ein. Danach darf nur root die Datei lesen:

```sh
sudo chmod 0600 /etc/yum.repos.d/swarmblock.repo
```

### D. Nginx-Panel (nicht nötig)

Das Image `swarmblock-panel` (nginx) liefert die statischen Dateien des Panels auf Port 8080 auf Loopback aus. Es ist eine
Alternative zum Panel im Master-Image und wird **für den normalen Betrieb nicht benötigt**. Ein TLS-Reverse-Proxy davor liefert das
Panel aus und leitet `/api/v1` an den Admin-Listener weiter. Das Proxy-Beispiel in `web/README.md` (Caddy und nginx) zeigt die
Weiterleitung. In `master.toml` des Masters:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]               # die Adresse des Proxys
admin_allowed_origins = ["https://panel.example.org"] # genau der Origin, den der Browser sieht
```

Die Client-Adresse für das Audit-Log kommt nur dann aus `X-Forwarded-For`, wenn die Verbindung von einer Adresse in
`admin_trusted_proxies` kommt. Panel und API müssen im Browser denselben Origin haben.
