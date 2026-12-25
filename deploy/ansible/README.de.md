[English](README.md) | Deutsch

# swarmblock – Installation mit Ansible

Dieses Playbook richtet eine vollständige swarmblock-Installation ein: den **Master** in Docker mit dem Webpanel und
beliebig viele **Clients** aus dem Paketarchiv. Du trägst IP-Adressen und ein paar Einstellungen ein, das Playbook erledigt
den Rest. Die manuellen Schritte, die es ersetzt, stehen in [QUICKSTART](../../docs/de/QUICKSTART.md),
[MASTER-DOCKER](../../docs/de/MASTER-DOCKER.md) und [CLIENT](../../docs/de/CLIENT.md).

## Voraussetzungen

- **Steuerrechner:** Linux oder macOS mit `ansible-core` (getestet mit 2.21). Es wird keine Collection benötigt.
- **Master-Host:** Debian 13 oder Ubuntu 24.04. Debian 12 hat kein Paket für Docker Compose v2 und wird mit einer Meldung
  abgelehnt. Docker und Compose v2 werden aus der Distribution installiert, falls sie fehlen.
- **Client-Hosts:** Debian 12 oder 13, Ubuntu 24.04, Rocky Linux 9 oder Alma Linux 9.
- **SSH:** ein Benutzer mit Schlüssel, der sich auf allen Hosts anmelden kann und `sudo` ohne Passwortabfrage ausführen darf
  (oder mit Passwortabfrage, dann mit `--ask-become-pass` starten). Die Prüfung der Host-Schlüssel bleibt an: Bestätige
  jeden neuen Host-Schlüssel einmal (`ssh <host>` vom Steuerrechner aus).
- **Netzwerk:** die Clients erreichen den Master auf TCP 7443 (Clients) und 7444 (Registrierung). Der Master wird nicht für
  das öffentliche Netz geöffnet. Die Admin-API (8443) hört nur auf dem Master-Host und wird über einen SSH-Tunnel erreicht.
  Das Playbook ändert keine Firewall. Docker veröffentlicht die Ports 7443 und 7444 selbst, und ufw oder die INPUT-Regeln
  filtern sie nicht. Begrenze sie deshalb in der Kette DOCKER-USER oder mit einer Firewall vor dem Host.
- **Name:** ein DNS-Name für den Master, der zu dessen Zertifikat passt. Ein Client, der ihn nicht auflösen kann, bekommt
  dafür eine Zeile in `/etc/hosts`, markiert mit `# swarmblock ansible`; das Playbook korrigiert nur diese Zeile.

## 1. IP-Adressen eintragen

```sh
cd deploy/ansible
cp inventory/hosts.example.ini inventory/hosts.ini
```

Bearbeite `inventory/hosts.ini` (wird von Git ignoriert). Genau ein Master, beliebig viele Clients. Der Master darf
zusätzlich auch Client sein: Trage dann seine Adresse auch unter `[clients]` ein.

```ini
[master]
192.0.2.10

[clients]
192.0.2.11
192.0.2.12
```

## 2. Drei Werte setzen

Bearbeite `inventory/group_vars/all.yml`:

- `swarmblock_master_host`: der Name, unter dem die Clients den Master erreichen, zum Beispiel `master.example.org`. Pflicht.
- `swarmblock_allowlist`: deine eigenen Netze, zum Beispiel `["192.0.2.0/24"]`. Pflicht: Clients blockieren diese nie.
  Die Adresse des Rechners, von dem du Ansible startest, und die Master-Adresse werden automatisch ergänzt.
- `swarmblock_version`: die Version (`0.4.1`). Lass sie stehen, außer du möchtest eine andere Version.

Lass `swarmblock_dry_run: true` vorerst stehen (siehe Schritt 6).

## 3. Ausführen

```sh
ansible-playbook site.yml
```

Der Lauf geht der Reihe nach: Prüfung der Einstellungen, Master (Docker, Zertifikat, Passphrase, Admin-Token, Zone,
Szenarien), dann die Clients (Paket, Registrierung, Freigabe, Enforcer). Eine fehlende Einstellung bricht den Lauf ab,
bevor ein Host kontaktiert wird. Am Ende gibt das Playbook den Hinweis zur Sicherung der Passphrase und die Befehle für
die Panel-Benutzer aus.

**Sichere jetzt die Passphrase.** Die Datei `/opt/swarmblock-master/secrets/keystore_passphrase` auf dem Master-Host ist
der Schlüssel zur Datenbank und zu allen Schlüsseln. Kopiere sie in deinen Passwort-Manager. Die Datei wird nicht auf den
Steuerrechner kopiert.

## 4. Prüfen

```sh
ansible-playbook site.yml          # ein zweiter Lauf muss changed=0 melden
```

Auf dem Master-Host (als root):

```sh
cd /opt/swarmblock-master && docker compose ps            # master: running
swarmblockctl client list --zone default                  # jeder Client: active
swarmblockctl decision list --zone default                # Sperren (leer ist normal)
```

Das Admin-Token für `swarmblockctl` (`/root/.config/swarmblock/admin.token` auf dem Master-Host, 30 Tage gültig) wird
bei einem Lauf erneuert, wenn es in weniger als 7 Tagen abläuft. Ein Lauf nach längerer Pause repariert es trotzdem: Ein
abgelaufenes Token wird über den Bootstrap-Weg ersetzt, das alte wird gesperrt.

## 5. Panel-Benutzer

Das Playbook legt keinen Panel-Benutzer an: Passwort und TOTP sind persönlich. Die Befehle dafür gibt der Lauf am Ende auf
dem Master-Host aus, als root. Das Panel erreichst du unter `https://localhost:8443` auf dem Master-Host oder über einen
SSH-Tunnel: `ssh -L 8443:127.0.0.1:8443 <benutzer>@<master>`, dann `https://localhost:8443` im Browser.

## 6. Dry-Run ausschalten

`swarmblock_dry_run: true` bedeutet: Die Clients berechnen die Sperren und protokollieren sie, **setzen aber keine
Firewall-Regel**. Prüfe die geplanten Sperren zuerst (`swarmblockctl decision list --zone default` auf dem Master-Host).
Danach:

```sh
ansible-playbook site.yml -e swarmblock_dry_run=false
```

oder setze `swarmblock_dry_run: false` in `all.yml`. Die Clients setzen dann echte Sperren. Enforcer und Daemon starten
auf den Clients neu, bei denen sich die Einstellung geändert hat; sonst wird nichts angefasst.

## 7. Client später hinzufügen

Trage seine Adresse unter `[clients]` in `inventory/hosts.ini` ein und starte `ansible-playbook site.yml` erneut.
Der neue Client wird mit seiner eigenen ID registriert und freigegeben. Die anderen Clients und der Master werden nicht
verändert (`changed=0`, kein Neustart). Nur den neuen Host ausführen: `ansible-playbook site.yml -l 192.0.2.13`.

Die Freigabe ist an die Adresse gebunden, unter der der Client in `inventory/hosts.ini` steht. Kommt der Client über eine
andere Adresse (zum Beispiel hinter NAT), lehnt der Master die Freigabe ab. Der Lauf bricht für diesen Host mit einer
Meldung ab. Prüfe dann den Client, gib ihn von Hand auf dem Master frei (`swarmblockctl client approve <ID> --zone default
--trust 0.9`) und starte den Lauf erneut.

## 8. Aktualisieren

Ändere `swarmblock_version` in `all.yml` und starte `ansible-playbook site.yml`. Der Master wird zuerst aktualisiert:
Bevor das Image wechselt, wird sein Volume nach `/opt/swarmblock-master/backup/` gesichert (Modus `0600`, nur root; das Archiv
enthält die Schlüssel, bewahre es so geheim auf wie die Passphrase). Danach startet das neue Image. Die Clients bekommen
das passende Paket. Zone, Clients und Sperren bleiben erhalten.

## 9. Sicherung

Die Sicherung bei einem Update sichert nur das Volume. Kopiere das Archiv verschlüsselt vom Master-Host weg.
Die Schritte zur Wiederherstellung stehen in [MASTER-DOCKER](../../docs/de/MASTER-DOCKER.md), Abschnitt 13.

## Was das Playbook nicht tut

- Es ändert keine Firewalls, kein DNS und keine SSH-Konfiguration der Hosts.
- Es legt keine Panel-Benutzer an und ändert keine Benutzer, Rollen oder Zertifikate, die du von Hand ersetzt hast.
- Es löscht nichts: keine Clients, keine Sicherungen, keine Sperren.
- `--check` prüft die Schritte, die den Host nicht verändern. Schritte, die Pakete installieren, Docker starten oder die
  Geheimnisse des Masters schreiben, werden übersprungen und als übersprungen angezeigt. Die Ausgabe der Prüfung ist bei
  einem neuen Host daher unvollständig.

## Referenz der Einstellungen

| Einstellung | Standard | Bedeutung |
|---|---|---|
| `swarmblock_version` | `0.4.1` | Version von Master-Image und Paketen |
| `swarmblock_master_host` | leer (Pflicht) | DNS-Name des Masters |
| `swarmblock_zone` | `default` | Zone der Clients |
| `swarmblock_allowlist` | leer (Pflicht) | Netze, die nie gesperrt werden |
| `swarmblock_dry_run` | `true` | nur berechnen und protokollieren |
| `swarmblock_journald_units` | leer | SSH-Units zum Lesen; leer = `ssh.service` (Debian, Ubuntu) oder `sshd.service` (RHEL-Familie) |

Hosts: `inventory/hosts.ini`, Gruppe `[master]` mit einer Adresse, Gruppe `[clients]` mit beliebig vielen.
