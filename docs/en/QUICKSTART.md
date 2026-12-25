English | [Deutsch](../de/QUICKSTART.md)

# swarmblock – Quick start with Docker

This quick start sets up the **master in Docker** with the web panel and connects a client. Details: [MASTER-DOCKER.md](MASTER-DOCKER.md). Without Docker: [MASTER-SERVICE.md](MASTER-SERVICE.md). Steps 1 to 4 run on the **Docker host**, steps 5 to 8 on the **client host** (Linux with systemd). The commands are for bash and zsh.

## 1. Get the files and set them up (Docker host)

Debian 12 has no Docker Compose v2 package in its distribution (only v1): use Debian 13 or Ubuntu 24.04 as Docker host.

```sh
export MASTER_HOST=master.example.org   # name under which clients reach the master
git clone --branch v0.4.2 --depth 1 https://git.ar21.de/sebleh/swarmblock.git "$HOME/swarmblock"
mkdir -p ~/swarmblock-master && cd ~/swarmblock-master
cp "$HOME/swarmblock/packaging/docker-compose.yml" .
sh "$HOME/swarmblock/packaging/docker/setup.sh" "$MASTER_HOST"
```

If `owner not changed` appears, run the `chown` command that the script prints, with `sudo`.

Check: `ls config secrets` shows `admin.crt`, `admin.key`, `master.toml` and `keystore_passphrase`.

**Keep a copy of `secrets/keystore_passphrase` in your password manager.** Without it, the database cannot be opened.

## 2. Start the master

```sh
cd ~/swarmblock-master
docker compose run --rm master init --config /etc/swarmblock/master.toml
docker compose up -d master
docker compose logs --tail 3 master
```

Check: the logs contain `master running`. Run `init` only once.

## 3. Install and set up swarmblockctl (Docker host)

Set up the package repository once (Debian, Ubuntu; the client host needs the same block, step 5):
```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update && sudo apt-get install swarmblockctl
```
Rocky, Alma, RHEL 9: the repository file and `sudo dnf install swarmblockctl` are in [CLIENT.md](CLIENT.md#set-up-the-package-repository).

The token goes straight into a file. It does not appear on the screen or in the shell history:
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

Check: `swarmblockctl zone list; echo "exit=$?"` ends with `exit=0`.

## 4. Zone, scenarios and panel user (Docker host)

```sh
swarmblockctl zone create default
swarmblockctl scenario set "$HOME/swarmblock/scenarios/default.toml" --yes
swarmblockctl scenario show
```

The user needs a password (at least 12 characters). You type it in. It does not appear on the screen:
```sh
( umask 077; IFS= read -rs pw && printf '%s\n' "$pw" > ~/.config/swarmblock/password.txt ); echo
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

The command shows `totp_secret: ...` **once**. Enter the secret into an authenticator app right away.

Replace the bootstrap token with a token for `swarmblockctl`, and revoke the bootstrap token (confirm with `y`). `<token-id>` is in the column `TOKEN-ID` of the row `bootstrap`:
```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

Open the panel at `https://localhost:8443` on the Docker host. From another computer, use `ssh -L 8443:127.0.0.1:8443 <user>@<docker-host>` and the same address. The address must be listed in `admin_allowed_origins` in `master.toml` (default: `https://localhost:8443`).

Check: `swarmblockctl scenario show` shows eight names under `scenarios:`.

## 5. Install the client (client host)

```sh
export MASTER_HOST=master.example.org   # as in step 1
export MASTER_IP=192.0.2.10              # IP of the Docker host, reachable from the client
export ALLOW=192.0.2.0/24                # your own networks, never blocked
```

Set up the repository as in step 3, and install the client. On Rocky, Alma and RHEL the SSH service is called `sshd.service`.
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

Check: `swarmblock-client --version` prints a version. More log sources: [CLIENT.md](CLIENT.md).

## 6. Enrollment and enforcer.toml (client host)

On the Docker host, create an enrollment token. It is valid once. Copy the line that starts with `swbe1.`:
```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

On the client host, store the line in a file that only root can read. Do not use an editor. Paste the line and press Enter:
```sh
sudo sh -c 'umask 077; IFS= read -r t && printf "%s\n" "$t" > /etc/swarmblock/enroll.token'
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
printf 'Client ID from the output of enroll: '; read -r CLIENT_ID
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

Check: `sudo grep -E '^(zone_id|client_id|peer_uid|dry_run)' /etc/swarmblock/enforcer.toml` shows four lines with your values.

## 7. Start and approve

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Check: `active` twice. Until the approval, the client gets HTTP `401`.

On the Docker host, approve the client. Replace `<client-id>` with the ID from step 6:
```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Check: `client '<client-id>' approved`.

## 8. Switch off the dry run (client host)

The client starts in **dry run**: it calculates the blocks, but it sets no firewall rule. Before you switch it off, check the list on the Docker host with `swarmblockctl decision list --zone default`.
```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Check: `dry run: inactive`. If `status` shows `cannot reach the enforcer` shortly after the restart, wait a few seconds and run the command again. From now on, the client sets real blocks. For a test with a test block, see [SETUP.md](SETUP.md), chapter 7.
