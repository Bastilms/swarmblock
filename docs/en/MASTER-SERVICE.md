English | [Deutsch](../de/MASTER-SERVICE.md)

# swarmblock – Master as a systemd service

This guide sets up the master as a systemd service on a Linux host, with the web panel. It is complete: binary, user,
passphrase, configuration, initialisation, start, certificate, panel, token, users, checks, backup and update. The master in
Docker is described in [MASTER-DOCKER.md](MASTER-DOCKER.md). A quick start for Docker with a client is in
[QUICKSTART.md](QUICKSTART.md).

Replace `master.example.org` with the name under which clients reach the master. Replace `<repository-path>` with the path of
the source code. Get it with `git clone --branch v0.4.0 --depth 1 https://git.ar21.de/sebleh/swarmblock.git`. All commands run on the master host.

## Run commands on the master

The master command runs as the user `swarmblock-master`:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master <command> --config /etc/swarmblock/master.toml
```

Files that the master should read are under `/etc/swarmblock/` and must belong to the user `swarmblock-master` or to root.
`swarmblockctl` runs as a normal user on the master host (section 9).

## 1. Binary

The master has no package. Build it from the source code (appendix "Build from source" in [SETUP.md](SETUP.md)) and install
it. `make` runs the build tools in a container; on the build machine you need Docker for this, the master itself does not:

```sh
cd <repository-path>
make build
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
/usr/bin/swarmblock-master 2>&1 | head -n 1
```

Expected output: `swarmblock-master: usage: swarmblock-master <command> -config master.toml [flags]`.

## 2. User and directories

The files come from the repository. They create the user `swarmblock-master` and the directory `/var/lib/swarmblock-master`:

```sh
cd <repository-path>
sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
sudo systemd-sysusers swarmblock.conf
sudo systemd-tmpfiles --create swarmblock.conf
id swarmblock-master
sudo install -d -m 0700 -o swarmblock-master -g swarmblock-master /var/lib/swarmblock-master
```

Expected output of `id`: one line with `uid=` and `gid=` for `swarmblock-master`.

## 3. Passphrase

The passphrase protects the key store. At least 16 characters. **Keep a copy in your password manager.** If it is lost, the
keys and the database can no longer be opened, and every client must enroll again.

```sh
sudo install -d -m 0755 /etc/swarmblock
openssl rand -base64 32 | sudo tee /etc/swarmblock/passphrase >/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase
sudo chmod 0600 /etc/swarmblock/passphrase
sudo ls -l /etc/swarmblock/passphrase
```

Expected output: `-rw------- 1 swarmblock-master swarmblock-master ... /etc/swarmblock/passphrase`. The master refuses any other
mode.

## 4. Configuration `master.toml`

Replace `master.example.org` with the name of the master. The admin API runs on `127.0.0.1:8443` with HTTPS and the certificate
from section 5. The panel is in `/usr/share/swarmblock/panel` (section 6).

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

Expected output: `10`. The clients reach the master over `7443` (data) and `7444` (enrollment). The name
`master.example.org` must be in `server_names` and in `enroll_public_endpoint`. All other keys: [SETUP.md](SETUP.md), chapter
"Keys of master.toml".

If the admin access should run over the network, set `admin_listen` to the address of the interface, name the network in
`admin_allowed_networks` and the origin of the browser in `admin_allowed_origins`. `0.0.0.0` is refused.

## 5. Certificate of the admin API

The certificate must contain the name under which you open the master in the browser (`localhost` for the SSH tunnel) and the
name of the master. A test certificate (not for production use):

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/swarmblock/admin.key -out /etc/swarmblock/admin.crt \
  -subj "/CN=master.example.org" -addext "subjectAltName=DNS:master.example.org,DNS:localhost"
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/admin.key
sudo chmod 0600 /etc/swarmblock/admin.key
sudo openssl x509 -in /etc/swarmblock/admin.crt -noout -subject -enddate
```

Expected output: `subject=CN = master.example.org` and `notAfter=` with a date one year in the future. For a certificate from
your own CA or from a public CA, replace the two files and keep the modes.

## 6. Panel files

The panel is a static application. `make web` builds it in the repository to `web/dist` (target `web` in the Makefile: type
check, lint, tests, build and `npm audit` in a Node container). Copy the result to the location from `admin_panel_dir`:

```sh
cd <repository-path>
make web
sudo install -d -m 0755 /usr/share/swarmblock/panel
sudo cp -r web/dist/. /usr/share/swarmblock/panel/
```

Check: `ls /usr/share/swarmblock/panel/index.html` shows the path.

## 7. Initialise

`init` creates the CA, the signing key and the database. It runs once, as the user of the master:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml
echo "exit=$?"
sudo ls /var/lib/swarmblock-master /var/lib/swarmblock-master/keys
```

Expected output: `exit=0`. The listing shows `master.db` and the directory `keys` with `ca.key` and `signing.key`.

A second run fails: `swarmblock-master: master already initialised` and `exit=1`. That is correct.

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

Expected output:

- `active`.
- four `LISTEN` lines: `*:7443`, `*:7444`, `127.0.0.1:8443` and `127.0.0.1:9464`.
- one log line `master running` with `master=master-1`.

The listeners open shortly after the start. If they are missing, repeat `ss` after two seconds. If the service is not `active`,
read `sudo journalctl -u swarmblock-master.service -n 50 --no-pager` and the list of errors below.

## 9. swarmblockctl and API token

Install `swarmblockctl` from the package repository (setup in [CLIENT.md](CLIENT.md), section "Set up the package
repository"):

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
```

Create the first token for the admin access. It goes straight into a file that only you can read. Then you enter the
connection for `swarmblockctl`:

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

Expected output: the header line `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` and `exit=0`.

## 10. Zone and first panel user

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

Open `https://localhost:8443` in the browser. On another computer, first open the tunnel
`ssh -L 8443:127.0.0.1:8443 <user>@<master-host>` and use the same address. Sign in as `alice`. The browser warns about the
certificate as long as it does not come from a CA that you trust.

Then replace the bootstrap token with a token for `swarmblockctl` and revoke the bootstrap token. The order matters: `swarmblockctl` needs a token until the end.

```sh
( umask 077; swarmblockctl api-token create --name ctl --role admin --scope master --ttl 720h > ~/.config/swarmblock/ctl.token ) \
  && mv ~/.config/swarmblock/ctl.token ~/.config/swarmblock/admin.token
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` is the column `TOKEN-ID` for `bootstrap`. Confirm with `y`.

More roles and scopes: [SETUP.md](SETUP.md), chapter "Users and roles".

## 11. Scenario package

The master signs the package itself when you pass it with `swarmblockctl`. This is the normal way:

```sh
swarmblockctl scenario set <repository-path>/scenarios/default.toml --yes
swarmblockctl scenario show
```

Expected output: `scenario package version <N> set: 8 scenarios`, then `version: <N>` and the names.

A locally signed package (for a client without the master) you create like this:

```sh
cd <repository-path>
sudo install -m 0644 scenarios/default.toml /etc/swarmblock/scenarios.toml
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario sign \
  -config /etc/swarmblock/master.toml -in /etc/swarmblock/scenarios.toml -out /var/lib/swarmblock-master/scenarios.pkg
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario verify \
  -config /etc/swarmblock/master.toml -in /var/lib/swarmblock-master/scenarios.pkg
```

Expected output: `ok: version <number>, 8 scenarios`. The source file must belong to root or to the master user. The client
takes the package as described in [CLIENT.md](CLIENT.md), section "Scenario package".

## 12. Register and approve a client

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Expected output: one line that starts with `swbe1.`. Pass it to the client securely. The token is valid once.

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: the client shows `STATUS pending`; after the approval `client '<client-id>' approved`.

## 13. Check

| Question | Command | Expected |
|---|---|---|
| is the service running | `systemctl is-active swarmblock-master.service` | `active` |
| listeners | `sudo ss -ltn \| grep -E ':(7443\|7444\|8443\|9464)'` | four lines |
| logs | `sudo journalctl -u swarmblock-master.service -n 20 --no-pager` | `master running` at the start |
| metrics | `curl -s http://127.0.0.1:9464/metrics \| grep -m 1 '^# HELP swarmblock_'` | one line with `# HELP swarmblock_` |
| clients | `swarmblockctl client list --zone default` | `STATUS approved` after the approval |

Metrics need a measured value only after the first event. Outside loopback, set `metrics_token_file`
([SETUP.md](SETUP.md), keys of `master.toml`).

## 14. Backup and restore

The master has no backup command of its own. Stop the master, back up the data directory and `/etc/swarmblock` (configuration, certificates, passphrase), and start it
again:

```sh
sudo systemctl stop swarmblock-master.service
sudo tar -C / -czf /root/swarmblock-master-backup.tar.gz var/lib/swarmblock-master etc/swarmblock
sudo systemctl start swarmblock-master.service
sudo chmod 0600 /root/swarmblock-master-backup.tar.gz
```

**The archive contains the passphrase and the keys. Take it off the host encrypted. Also keep a copy of the passphrase in your
password manager.**

Restore on a fresh host with the same version: install the binary (section 1), the user (section 2) and the panel files (section 6), unpack the archive under `/` (it contains `/etc/swarmblock` and `/var/lib/swarmblock-master`), check the owners (`/var/lib/swarmblock-master` belongs to `swarmblock-master`, mode `0700`), install the unit (section 8) and start the master. Test the restore before you need it.

## 15. Update

```sh
sudo systemctl stop swarmblock-master.service
cd <repository-path> && make build
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
sudo systemctl start swarmblock-master.service
systemctl is-active swarmblock-master.service
```

The store migrations run at the start. Back up first (section 14). Check: `master running` in `sudo journalctl`.

## 16. Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `no passphrase: set passphrase_file or use a systemd credential` | `passphrase_file` is missing | section 4 |
| `read passphrase: ...` with mode or owner | the file is readable by others or does not belong to the master user | `sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase` and `chmod 0600` |
| `passphrase must be at least 16 characters` | passphrase too short | create a new one before `init` (section 3) |
| `master already initialised` | `init` already ran | normal |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | the admin address lies outside the admin networks or is `0.0.0.0` | address of the interface inside `admin_allowed_networks` |
| `admin listen ... without certificate` | certificate missing | section 5 |
| `enroll_public_endpoint host ... must be one of server_names` | endpoint name missing from `server_names` | add the name, restart the service |
| `ss -ltn` shows no listener | the master ended at the start | `sudo journalctl -u swarmblock-master.service -n 50 --no-pager` |
| Browser: `403` when writing | `Origin` not in `admin_allowed_origins` | use the tunnel with `localhost:8443` |

More messages of the master: [SETUP.md](SETUP.md), chapter "Troubleshooting".
