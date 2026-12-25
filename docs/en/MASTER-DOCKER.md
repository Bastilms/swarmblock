English | [Deutsch](../de/MASTER-DOCKER.md)

# swarmblock – Master in Docker

This guide sets up the master with Docker Compose, with the web panel. It is complete: files, start, panel, token, users,
checks, own certificate, backup and image update. The master as a system service is described in
[MASTER-SERVICE.md](MASTER-SERVICE.md). A quick start with all steps up to the client is in [QUICKSTART.md](QUICKSTART.md).

Replace `master.example.org` with the name under which clients reach the master. Replace `<repository-path>` with the path of
the source code. Get it with `git clone --branch v0.4.1 --depth 1 https://git.ar21.de/sebleh/swarmblock.git`. The commands run on the Docker host. Debian 12 has no Docker Compose v2 package in its distribution (only v1): use Debian 13 or Ubuntu 24.04 as Docker host.

## Run commands on the master

All commands of this guide run in the directory `~/swarmblock-master`, which holds the file `docker-compose.yml`.

- Run the master command (`swarmblock-master`) in the running container:

  ```sh
  docker compose exec master /usr/local/bin/swarmblock-master <command> --config /etc/swarmblock/master.toml
  ```

- Use `docker compose run --rm master ...` only for `init`, before the first start. While the master runs, `run` fails
  (`Address already in use`), because the master has a fixed IP address.
- `swarmblockctl` runs on the Docker host, not in the container (section 6).

## 1. Files

| File | Origin | Content |
|---|---|---|
| `docker-compose.yml` | `packaging/docker-compose.yml` | service `master`, network `172.28.50.0/24` with fixed address `172.28.50.10`, ports, secret |
| `config/master.toml` | `setup.sh`, from `packaging/docker/master.toml` | configuration, paths inside the container |
| `config/admin.crt`, `config/admin.key` | `setup.sh` | certificate of the admin API and the panel |
| `secrets/keystore_passphrase` | `setup.sh` | passphrase of the key store |

Create the directory and copy the Compose file:

```sh
mkdir ~/swarmblock-master && cd ~/swarmblock-master
cp <repository-path>/packaging/docker-compose.yml .
```

Check: `ls` shows `docker-compose.yml`.

Images: `git.ar21.de/sebleh/swarmblock-master:panel` contains the master with the panel and is the default in the Compose file.
Choose a fixed version with `MASTER_IMAGE` (for example `git.ar21.de/sebleh/swarmblock-master:0.4.1-panel`). The image without
the panel has the tag without `-panel`. Locally, `make images` in the repository builds the images `swarmblock-master:panel` and
`swarmblock-master:latest` (see `packaging/README.md`); then set `MASTER_IMAGE=swarmblock-master:panel`.

The ports are published as follows: `7443` (clients) and `7444` (enrollment) on all interfaces of the Docker host,
`8443` (admin API and panel) only on `127.0.0.1`. The Docker host must let `7443` and `7444` be reached from the client networks;
do not open `8443` to the public network.

The network has a fixed address. If `172.28.50.0/24` is already in use on your side, change the subnet entry and the IP
`172.28.50.10` in `docker-compose.yml`, and the values `admin_listen` and `admin_allowed_networks` in `config/master.toml`
accordingly.

## 2. Setup script and passphrase

```sh
sh <repository-path>/packaging/docker/setup.sh master.example.org
```

The script creates `config/` and `secrets/` in the current directory. It generates the passphrase (32 characters of Base64), a
self-signed certificate for `master.example.org` and `localhost` (365 days), and the `master.toml` from the template.
Existing files stay unchanged, even if you run the script again. The script prints no secrets.

The master runs as user `65532` in the container. This user must be able to read the passphrase and the admin key.
If the warning `owner not changed` appears, run the command that the script prints as root:

```sh
sudo chown 65532:65532 secrets/keystore_passphrase config/admin.key
```

Check: `ls -ln secrets config` shows `keystore_passphrase` and `admin.key` with mode `600`.

**Keep a copy of the passphrase in your password manager.** If it is lost, the keys and the database can no longer be opened,
and every client must enroll again. The passphrase must have at least 16 characters.

## 3. Configuration `master.toml`

The script writes this file from the template (placeholders replaced):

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

- The paths in the container are fixed: the secret under `/run/secrets/`, the state in the volume `/var/lib/swarmblock`, the
  configuration under `/etc/swarmblock` (directory `config/`).
- `admin_listen` is the address inside the container. It must lie in the network `admin_allowed_networks`. `0.0.0.0` is refused.
- `admin_allowed_origins` names the origin with which the browser opens the panel. Through the SSH tunnel (section 5) this is
  `https://localhost:8443`.
- All other keys: [SETUP.md](SETUP.md), chapter "Keys of master.toml".

Check: `grep -c '^[a-z_]* =' config/master.toml` prints `11`.

## 4. Initialise and start

```sh
docker compose config --quiet && echo "compose file ok"
docker compose run --rm master init --config /etc/swarmblock/master.toml
echo "exit=$?"
docker compose up -d master
docker compose ps
docker compose logs --tail 5 master
```

Expected output:

- `compose file ok` and `exit=0` after `init`.
- `docker compose ps` shows `master` with the status `running`.
- The log line contains `master running` with `master=master-1`.

A second `init` fails with `master already initialised`. That is correct. Run `init` only once.

The master publishes `7443` and `7444`. Check from another host whether the port is reachable (for example
`nc -vz <docker-host> 7443`).

## 5. Admin API and panel in the browser

The admin API and the panel run on `https://localhost:8443` of the Docker host. The port is published only on `127.0.0.1`.

- **On the Docker host:** open `https://localhost:8443`.
- **From another computer:** open an SSH tunnel and use the same address:

  ```sh
  ssh -L 8443:127.0.0.1:8443 <user>@<docker-host>
  ```

  The browser then connects to `https://localhost:8443` on your own computer. The origin matches
  `admin_allowed_origins`, and the certificate contains `localhost`.

The panel is included in the image (target `master-panel`, directory `/usr/share/swarmblock/panel`). You do not need to copy
anything.

The browser warns about the self-signed certificate. Replace the certificate with your own (section 9), or accept the warning
knowingly.

Check without a browser (on the Docker host):

```sh
curl -s --cacert config/admin.crt https://localhost:8443/ | grep -o '<title>[^<]*</title>'
```

Expected output: `<title>swarmblock Webpanel</title>`.

## 6. swarmblockctl on the Docker host

Install `swarmblockctl` from the package repository. The setup of the repository is in [CLIENT.md](CLIENT.md), section
"Set up the package repository".

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
swarmblockctl --help | head -n 1
```

Expected output: `usage: swarmblockctl [options] <command> [arguments] [options]`.

## 7. First API token

You create the token in the container. It goes straight into a file that only you can read. Then you enter the
connection for `swarmblockctl`:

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

Expected output: the header line `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` and `exit=0`.

The token has the role `admin` and the scope `master`. Replace it with a token for `swarmblockctl` as soon as the first panel user exists (section 8).

## 8. Zone and first panel user

```sh
swarmblockctl zone create default
```

Expected output: `zone 'default' created`.

The user has a password (at least 12 characters) and a TOTP code. Write the password into a file that only you can read:

```sh
install -m 0600 /dev/null ~/.config/swarmblock/password.txt
# write the password into the file, then:
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Expected output: the note that the TOTP secret is shown only once, the URI `otpauth://totp/...` and
`totp_secret: <base32-secret>`. Enter the secret into an authenticator app now.

Check the sign-in in the panel (section 5). Then replace the bootstrap token with a token for `swarmblockctl` and revoke the bootstrap token. The order matters: `swarmblockctl` needs a token until the end.

```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` is the column `TOKEN-ID` for `bootstrap`. Confirm with `y`.

More users and roles: [SETUP.md](SETUP.md), chapter "Users and roles". To disable a user, use
`swarmblockctl user disable <name>`.

## 9. Own certificate instead of the self-signed one

The certificate must contain the name under which you open the master in the browser (`localhost` for the SSH tunnel) and
`master.example.org`. Put the files in `config/`:

- `config/admin.crt`: the certificate (PEM), `config/admin.key`: the key (PEM, mode 600, owner 65532).
- For a certificate from a public CA, you do not need to check it with `ca` in `ctl.toml`; remove the line `ca` there.

```sh
sudo chown 65532:65532 config/admin.key
docker compose restart master
docker compose logs --tail 3 master
```

Expected output: `master running`. Check the certificate with `swarmblockctl zone list`.

## 10. Distribute the scenario package

The master signs the package itself when you pass it with `swarmblockctl`. This is the normal way:

```sh
swarmblockctl scenario set <repository-path>/scenarios/default.toml --yes
swarmblockctl scenario show
```

Expected output: `scenario package version <N> set: 8 scenarios`, then `version: <N>` and the names.

A client that should work without the master needs a locally signed package. Create it with `scenario sign`. The container is
read-only; the source and the output are therefore in mounts. `VOL` is the volume name from section 13. The command runs with
`--network none`, because otherwise the container with the fixed IP does not start. `-in` and `-out` are files; standard input
and output are not supported:

```sh
VOL=<name-from-docker-volume-ls>
docker run --rm --network none \
  -v "$VOL":/var/lib/swarmblock \
  -v "$PWD/config:/etc/swarmblock:ro" \
  -v "$PWD/secrets/keystore_passphrase:/run/secrets/keystore_passphrase:ro" \
  -v "<repository-path>/scenarios:/scen:ro" \
  git.ar21.de/sebleh/swarmblock-master:panel \
  scenario sign --config /etc/swarmblock/master.toml -in /scen/default.toml -out /var/lib/swarmblock/scenarios.pkg
```

Expected output: no line, `exit=0`. Check the package with the same `docker run`, but with the command `scenario verify --config /etc/swarmblock/master.toml -in /var/lib/swarmblock/scenarios.pkg`.
Expected output: `ok: version <N>, 8 scenarios`.

The file is then in the volume. Fetch it with `docker compose cp master:/var/lib/swarmblock/scenarios.pkg .` and place it on the
client (mode 0644, [CLIENT.md](CLIENT.md)).

## 11. Register and approve a client

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Expected output: one line that starts with `swbe1.`. Pass it to the client securely ([CLIENT.md](CLIENT.md), chapter
"Enrollment"). The token is valid once.

After the enrollment, the client waits for the approval:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: the client shows `STATUS pending`; after the approval `client '<client-id>' approved`.

## 12. Check

| Question | Command | Expected |
|---|---|---|
| is the master running | `docker compose ps` | `master` with `running` |
| logs | `docker compose logs --tail 20 master` | no error line; `master running` at the start |
| zones | `swarmblockctl zone list` | zone `default` |
| clients | `swarmblockctl client list --zone default` | `STATUS active` after the approval |
| active blocks | `swarmblockctl decision list --zone default` | list (empty is normal) |

Metrics (`metrics_listen`) listen on `127.0.0.1:9464` in the container and are not published. The Docker master does not
provide them from outside in this version.

## 13. Backup and restore

The master has no backup command of its own. A consistent backup needs the volume (database, keys) and the passphrase. Keep
the passphrase in your password manager; it is not in the archive.

The volume is called `<project>_master-data`; the project is named like the directory. Set `VOL` to the name from
`docker volume ls` (it ends in `_master-data`):

```sh
VOL=<name-from-docker-volume-ls>
docker compose stop master
docker run --rm -v "$VOL":/data:ro -v "$PWD":/backup alpine:3.22 \
  tar czf /backup/master-data-backup.tar.gz -C /data .
docker compose start master
docker compose logs --tail 3 master
```

Check: `tar tzf master-data-backup.tar.gz | head -3` shows `./master.db` and `./keys/`.

**The archive contains the keys. Keep it as secret as the passphrase, and encrypt it before you take it off the host.**

Restore on a fresh Docker host (same version): create the directory and the Compose file as in section 1, fill `config/` and
`secrets/` with the passphrase from the password manager (section 2, without a new passphrase), create the volume once empty,
and load the archive:

```sh
docker compose create master
VOL=<name-from-docker-volume-ls>
docker run --rm -v "$VOL":/data -v "$PWD":/backup alpine:3.22 \
  sh -c 'cd /data && tar xzf /backup/master-data-backup.tar.gz'
docker compose up -d master
```

Test the restore before you need it.

## 14. Update the image

```sh
docker compose stop master
docker compose pull master
docker compose up -d master
docker compose logs --tail 5 master
```

The store migrations run at the start. Back up first (section 13). Check: the log line `master running` appears. To use a
particular version, set `MASTER_IMAGE` before the `pull`, for example
`export MASTER_IMAGE=git.ar21.de/sebleh/swarmblock-master:0.4.1-panel`.

## 15. Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `read passphrase: ...` with mode or owner | the passphrase does not belong to 65532 or is readable by others | `sudo chown 65532:65532 secrets/keystore_passphrase` and `chmod 600` |
| `passphrase must be at least 16 characters` | passphrase too short | create a new one before `init` (section 2) |
| `Address already in use` at `docker compose run` | the master runs and has the fixed IP | use `docker compose exec` (section "Run commands on the master") |
| `master already initialised` | `init` already ran | normal |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | `admin_listen` lies outside the network or is `0.0.0.0` | address `172.28.50.10:8443` as in the pattern (section 3) |
| `admin listen ... without certificate` | certificate missing | run section 2 again, or section 9 |
| `enroll_public_endpoint host ... must be one of server_names` | endpoint name missing from `server_names` | add the name, `docker compose restart master` |
| Browser: `403` when writing | `Origin` not in `admin_allowed_origins` | use the tunnel with `localhost:8443` |
| `owner not changed` at `setup.sh` | the files still belong to you | run the printed `chown` command as root |

More messages of the master: [SETUP.md](SETUP.md), chapter "Troubleshooting".
