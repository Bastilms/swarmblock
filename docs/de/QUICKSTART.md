[English](../en/QUICKSTART.md) | Deutsch

# swarmblock – Schnellstart mit Docker

Dieser Schnellstart richtet den **Master in Docker** mit Webpanel ein und verbindet einen Client. Details: [MASTER-DOCKER.md](MASTER-DOCKER.md). Ohne Docker: [MASTER-SERVICE.md](MASTER-SERVICE.md). Die Schritte 1 bis 4 laufen auf dem **Docker-Host**, die Schritte 5 bis 8 auf dem **Client-Host** (Linux mit systemd). Die Befehle sind für bash und zsh.

## 1. Dateien holen und einrichten (Docker-Host)

Debian 12 hat im Paketarchiv kein Paket für Docker Compose v2, nur v1: Nimm als Docker-Host Debian 13 oder Ubuntu 24.04.

```sh
export MASTER_HOST=master.example.org   # Name, unter dem Clients den Master erreichen
git clone --branch v0.4.2 --depth 1 https://git.ar21.de/sebleh/swarmblock.git "$HOME/swarmblock"
mkdir -p ~/swarmblock-master && cd ~/swarmblock-master
cp "$HOME/swarmblock/packaging/docker-compose.yml" .
sh "$HOME/swarmblock/packaging/docker/setup.sh" "$MASTER_HOST"
```

Erscheint `owner not changed`, führe den ausgegebenen `chown`-Befehl mit `sudo` aus.

Prüfung: `ls config secrets` zeigt `admin.crt`, `admin.key`, `master.toml` und `keystore_passphrase`.

**Bewahre eine Kopie von `secrets/keystore_passphrase` im Passwort-Manager auf.** Ohne sie ist die Datenbank verloren.

## 2. Master starten

```sh
cd ~/swarmblock-master
docker compose run --rm master init --config /etc/swarmblock/master.toml
docker compose up -d master
docker compose logs --tail 3 master
```

Prüfung: die Logs enthalten `master running`. `init` läuft nur einmal.

## 3. swarmblockctl installieren und einrichten (Docker-Host)

Richte das Paket-Repository einmal ein (Debian, Ubuntu; der Client-Host braucht denselben Block, Schritt 5):
```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update && sudo apt-get install swarmblockctl
```
Rocky, Alma, RHEL 9: Repository-Datei und `sudo dnf install swarmblockctl` stehen in [CLIENT.md](CLIENT.md#paket-repository-einrichten).

Das Token geht direkt in eine Datei, es erscheint weder auf dem Bildschirm noch in der Shell-History:
```sh
install -d -m 0700 ~/.config/swarmblock
( umask 077; docker compose exec -T master /usr/local/bin/swarmblock-master api-token create --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h > ~/.config/swarmblock/admin.token )
cat > ~/.config/swarmblock/ctl.toml <<TOML
url = "https://localhost:8443"
token_file = "$HOME/.config/swarmblock/admin.token"
ca = "$HOME/swarmblock-master/config/admin.crt"
TOML
swarmblockctl zone list; echo "exit=$?"
```

Prüfung: `swarmblockctl zone list` endet mit `exit=0`.

## 4. Zone, Szenarien und Panel-Benutzer (Docker-Host)

```sh
swarmblockctl zone create default
swarmblockctl scenario set "$HOME/swarmblock/scenarios/default.toml" --yes
swarmblockctl scenario show
```

Der Benutzer braucht ein Passwort (mindestens 12 Zeichen). Du tippst es ein, es erscheint nicht auf dem Bildschirm:
```sh
( umask 077; IFS= read -rs pw && printf '%s\n' "$pw" > ~/.config/swarmblock/password.txt ); echo
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Der Befehl zeigt `totp_secret: ...` **einmal**. Trage das Geheimnis sofort in eine Authenticator-App ein.

Ersetze das Bootstrap-Token durch ein Token für `swarmblockctl` und widerrufe das Bootstrap-Token (Bestätigung mit `y`). `<token-id>` steht in der Spalte `TOKEN-ID` der Zeile `bootstrap`:
```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

Das Panel öffnest du unter `https://localhost:8443` auf dem Docker-Host, von einem anderen Rechner per `ssh -L 8443:127.0.0.1:8443 <user>@<docker-host>` und derselben Adresse. Die Adresse muss in `admin_allowed_origins` der `master.toml` stehen (Standard: `https://localhost:8443`).

Prüfung: `swarmblockctl scenario show` zeigt in `scenarios:` acht Namen.

## 5. Client installieren (Client-Host)

```sh
export MASTER_HOST=master.example.org   # wie in Schritt 1
export MASTER_IP=192.0.2.10              # IP des Docker-Hosts, vom Client aus erreichbar
export ALLOW=192.0.2.0/24                # deine eigenen Netze, werden nie gesperrt
```

Richte das Repository wie in Schritt 3 ein und installiere den Client. Auf Rocky, Alma und RHEL heißt der SSH-Dienst `sshd.service`.
```sh
sudo apt-get update && sudo apt-get install swarmblock-client     # Rocky, Alma, RHEL: sudo dnf install swarmblock-client
echo "$MASTER_IP $MASTER_HOST" | sudo tee -a /etc/hosts >/dev/null
sudo tee /etc/swarmblock/client.toml >/dev/null <<TOML
state_dir = "/var/lib/swarmblock"
allowlist = ["$ALLOW"]

[master]
url = "https://$MASTER_HOST:7443"
addr = "$MASTER_HOST:7443"

[sources]
journald_units = ["ssh.service"]
TOML
```

Prüfung: `swarmblock-client --version` gibt eine Version aus. Weitere Log-Quellen: [CLIENT.md](CLIENT.md).

## 6. Registrieren und enforcer.toml (Client-Host)

Erzeuge auf dem Docker-Host ein Enrollment-Token. Es ist einmal gültig; kopiere die Zeile mit `swbe1.`:
```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Lege sie auf dem Client-Host ohne Editor in einer Datei ab, die nur root lesen kann. Füge die Zeile ein und drücke Enter:
```sh
sudo sh -c 'umask 077; IFS= read -r t && printf "%s\n" "$t" > /etc/swarmblock/enroll.token'
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
printf 'Client-ID aus der Ausgabe von enroll: '; read -r CLIENT_ID
sudo tee /etc/swarmblock/enforcer.toml >/dev/null <<TOML
zone_id = "default"
client_id = "$CLIENT_ID"
master_public_key_file = "/etc/swarmblock/master.pub"
master_endpoints = ["$MASTER_IP"]
allowlist = ["$ALLOW"]
backend = "nftables"
dry_run = true

[ipc]
peer_uid = $(id -u swarmblock)
TOML
```

Prüfung: `sudo grep -E '^(zone_id|client_id|peer_uid|dry_run)' /etc/swarmblock/enforcer.toml` zeigt vier Zeilen mit deinen Werten.

## 7. Starten und freigeben

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Prüfung: zweimal `active`. Bis zur Freigabe meldet der Client HTTP `401`.

Auf dem Docker-Host gibst du den Client frei. Setze `<client-id>` aus Schritt 6 ein:
```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Prüfung: `client '<client-id>' approved`.

## 8. Dry-Run ausschalten (Client-Host)

Der Client startet im **Dry-Run**: er berechnet Sperren, setzt aber keine Firewall-Regel. Prüfe vorher die Liste mit `swarmblockctl decision list --zone default` auf dem Docker-Host.
```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Prüfung: `dry run: inactive`. Meldet `status` kurz nach dem Neustart `cannot reach the enforcer`, warte einige Sekunden und wiederhole den Befehl. Ab jetzt setzt der Client echte Sperren. Einen Test mit einer Testsperre beschreibt [SETUP.md](SETUP.md), Kapitel 7.
