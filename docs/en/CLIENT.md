English | [Deutsch](../de/CLIENT.md)

# swarmblock – Client

This guide installs and configures the client daemon on a Linux host. The master runs somewhere else
([MASTER-DOCKER.md](MASTER-DOCKER.md) or [MASTER-SERVICE.md](MASTER-SERVICE.md)). The quick start with all steps is in
[QUICKSTART.md](QUICKSTART.md).

A client host runs two services, and a third one if it reads Docker logs:

- `swarmblock-client.service`: the daemon. It reads the log sources, detects attacks with the scenarios, sends signals to the
  master and receives the signed block lists.
- `swarmblock-enforcer.service`: the enforcer. It runs as its own user with only `CAP_NET_ADMIN` and applies the block list
  with nftables. The daemon starts only together with it.
- `swarmblock-docker-reader.service`: reads Docker container logs for the daemon (section "Log sources").

Run all commands of this guide as root (or with `sudo`) on the client host, unless stated otherwise.

## Set up the package repository

The packages are in the public registry `https://git.ar21.de/api/packages/sebleh/`.

### Debian and Ubuntu (apt)

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc \
  https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

Check: `apt-cache policy swarmblock-client | head -3` shows a line `Installed:` or `Candidate:` with the version (for example
`0.4.2-1`) and a source line with `git.ar21.de`.

Install the admin CLI `swarmblockctl` on the master host or the workstation in the same way, with or without the client:
`sudo apt-get install swarmblockctl`. It has no dependencies, starts no service and creates no user.
Check: `swarmblockctl --help | head -n 1` shows `usage: swarmblockctl [options] <command> [arguments] [options]`.

### Rocky, Alma, RHEL 9 (dnf)

The repository file that the registry generates sets `gpgcheck=1`. The `.rpm` files are not signed, so dnf would refuse
them. The file below therefore sets `gpgcheck=0` and keeps `repo_gpgcheck=1`, which checks the signed repository metadata.
Never set both to `0`.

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

Check: `rpm -q swarmblock-client` shows `swarmblock-client-0.4.2-1.x86_64` (or `.aarch64`). For `swarmblockctl`, use
`sudo dnf install swarmblockctl`.

If `dnf` or `apt` reports a signature or checksum error, stop and check the key URL and the registry before you change any
setting. Both package managers refuse a changed index and a changed package. Do not switch off the check to get past such an
error.

The installed version is shown by `swarmblock-client --version`.

### macOS

`swarmblockctl` is also built for macOS from version 0.4.2 on, as a plain binary without a package: `arm64` for Apple silicon,
`amd64` for Intel Macs. Download the file of your version from the release page, `https://git.ar21.de/sebleh/swarmblock/releases`,
together with `SHA256SUMS`. The examples use version 0.4.2 on Apple silicon; for an Intel Mac use `darwin_amd64`.

Check the checksum (the line with the file name is compared with the downloaded file):

```sh
cd ~/Downloads
grep 'swarmblockctl_0.4.2_darwin_arm64$' SHA256SUMS | shasum -a 256 -c -
```

Continue only if the output ends with `: OK`. Otherwise delete the downloaded file and download it again.
The checksum shows only that the download matches the release page. It does not prove who built the file, because the file
has no signature.

Make the file executable and move it to a folder of your user, `~/bin`. No `sudo` is needed:

```sh
chmod +x swarmblockctl_0.4.2_darwin_arm64
mkdir -p ~/bin
mv swarmblockctl_0.4.2_darwin_arm64 ~/bin/swarmblockctl
```

If `~/bin` is not in your `PATH` yet, add this line to `~/.zshrc` and open a new terminal: `export PATH="$HOME/bin:$PATH"`.

Check: `swarmblockctl --version` shows `swarmblockctl 0.4.2`.

Gatekeeper: the file is not signed and not notarised. A browser download gets the quarantine mark, and macOS then blocks
the first start. Remove the mark only if you trust the release page. The checksum does not prove that the file is genuine;
it only shows that the download matches the release page:

```sh
xattr -d com.apple.quarantine ~/bin/swarmblockctl
```

If the file has no quarantine mark (for example because you copied it without a browser), `xattr` reports that the
attribute does not exist. That is harmless.

### What the package installs

- `/usr/bin/swarmblock-client`
- the units `swarmblock-client.service`, `swarmblock-enforcer.service` and `swarmblock-docker-reader.service` in
  `/usr/lib/systemd/system/`
- `/usr/lib/sysusers.d/swarmblock.conf` and `/usr/lib/tmpfiles.d/swarmblock.conf`
- example configurations and licence files in `/usr/share/doc/swarmblock-client/`

It does not install `/etc/swarmblock/client.toml` or `enforcer.toml`. It starts no service.

| User | Purpose |
|---|---|
| `swarmblock` | client daemon, group `swarmblock` |
| `swarmblock-enforcer` | enforcer; member of the group `swarmblock` |
| `swarmblock-docker` | Docker log reader; gets the group `docker` only while it runs |

The Docker log reader needs the group `docker`. Install Docker before you start this unit. Without Docker, the unit fails with
the status `216/GROUP`.

Check: `id swarmblock && id swarmblock-enforcer` shows two lines with `uid=`. The line of the enforcer contains `groups=` with
`swarmblock`.

## Check the configuration and installation

```sh
id swarmblock-enforcer
systemctl cat swarmblock-client.service | head -3
nft --version
```

Expected output: the enforcer user with `groups=` including `swarmblock`; the first lines of the unit, which start with
`# /lib/systemd/system/swarmblock-client.service`; and a version line such as `nftables v1.0.9 (...)`.

If `nft` is missing, install the package `nftables`. The package recommends it, so it is normally present.

## client.toml

Create `/etc/swarmblock/client.toml`. Replace `master.example.org` with the name of the master (the same name as in its
`server_names`). `allowlist` names the networks that this client must never block (own networks, management network).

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

Expected output: `10`. Replace `192.0.2.0/24` with your own networks, or remove the line; the key may also be missing.

- `url` is only `https://host[:port]`. Its host is the TLS server name that the master certificate must contain. `addr` is the
  `host:port` to which the client connects. The two can differ, for example if the name resolves to another address.
- `journald_units` names the systemd units with `.service`. The source ID is the unit without `.service` (`journald:ssh`). On
  Debian and Ubuntu the SSH service is called `ssh.service`; on Rocky, Alma and RHEL it is `sshd.service`.
- Without a source, the daemon detects nothing. More sources: section "Log sources".

Keys of `client.toml` (from `internal/client/config.go`). Unknown keys are refused. Missing keys get their default values.

| Key | Default | Meaning |
|---|---|---|
| `state_dir` | none, required | state database `state.db` and keys (`keys/`). The unit creates it as `/var/lib/swarmblock`. |
| `service_user` | `swarmblock` | user that runs the daemon. Enrollment as root hands the state over to this user. |
| `master_key_file` | `/etc/swarmblock/master.pub` | pinned public key of the master. It is written at enrollment. |
| `enforcer_socket` | `/run/swarmblock/enforcer.sock` | socket of the enforcer. Must be absolute. |
| `scenario_package` | empty | local signed package (section "Scenario package"). If set, the master's package is ignored. |
| `allowlist` | empty | CIDR prefixes that the detection never blocks. |
| `trusted_proxies` | empty | CIDR prefixes whose `X-Forwarded-For` header the detection reads. |
| `batch_interval_secs` | `2` | signals are sent in batches; 1 to 5 seconds. |
| `batch_max` | `100` | signals per batch; 1 to 500. |
| `[master] url` | none, required | `https://host[:port]`, without path, without user name. |
| `[master] addr` | none, required | `host:port` that is dialled. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | waiting time when reconnecting. |
| `[master] heartbeat_interval_secs` | `30` | heartbeat to the master. |
| `[master] renew_remaining_fraction` | `0.3333` | certificate renewal when this fraction of the lifetime is left. Between 0 and 1. |
| `[sources] files` | empty | absolute paths of the log files to read. |
| `[sources] journald_units` | empty | systemd units that are read through `journalctl`. |
| `[sources] journalctl_path` | `/usr/bin/journalctl` | path of `journalctl`. Absolute. |
| `[sources.syslog]` | off | syslog receiver over TCP, optionally TLS. |
| `[sources.docker]` | off | Docker containers through the reader. |
| `[sources.kubernetes]` | off | pod logs from the node. |
| `[immediate] ttl_secs` | `3600` | lifetime of an immediate block that the daemon starts itself. |
| `[immediate] limit` | `3` | immediate blocks allowed per period. |
| `[immediate] period_secs` | `3600` | period of the limit for immediate blocks. |

## Enrollment

Enrollment needs a token from the master (master guide, section "Register and approve a client"). The zone must exist
beforehand. Write the token into a file that only root can read, and then enroll:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# open the file in an editor, paste the one line that starts with swbe1., and save
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
echo "exit=$?"
sudo rm -f /etc/swarmblock/enroll.token
```

Expected output: `enrolled as client <client-id> in zone default; master key installed as /etc/swarmblock/master.pub;
waiting for approval by an administrator` and `exit=0`. Note the `<client-id>`; you need it for the enforcer and the
approval.

Check the key file and the state:

```sh
sudo ls -l /etc/swarmblock/master.pub
sudo ls -ld /var/lib/swarmblock /var/lib/swarmblock/keys
```

Expected output: `master.pub` with mode `-rw-r--r--` and owner `root`. Both directories belong to `swarmblock`, mode
`drwx------`. **If `master.pub` has mode `600`, the enforcer cannot read it.** This happens with a restrictive umask.
Fix it with `sudo chmod 0644 /etc/swarmblock/master.pub`.

If the token is refused, it is already used, expired, or comes from another master. Create a new token and repeat this step.
Until the approval, the master answers `401`, and the daemon logs it.

## enforcer.toml

Create `/etc/swarmblock/enforcer.toml`. The enforcer checks that the file belongs to root or to its own user, and that it is
not writable by group or others.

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

Replace the placeholders before you run the block:

- `<client-id>`: the ID from the enrollment.
- `<master-ip>`: the IP address of the master as an IP literal. Host names are refused, because the enforcer has no DNS. This
  address is never blocked.
- `192.0.2.0/24`: your own networks (as in `client.toml`, or remove the line).

Expected output: four lines with your values; `dry_run = true` and the numeric `peer_uid`.

**The client starts in dry run.** It calculates the block list and logs it, but writes no firewall rule. Switch off the dry
run when the client should set real blocks: `dry_run = false` in `enforcer.toml`, then restart the enforcer and the daemon
(section "Start the services").

Keys of `enforcer.toml` (from `internal/enforce/config.go`). Unknown keys are refused.

| Key | Default | Meaning |
|---|---|---|
| `zone_id` | none, required | zone of the client. |
| `client_id` | none, required | client ID from the enrollment. |
| `master_public_key_file` | none, required | pinned key of the master (owner root, `0644`). |
| `master_endpoints` | none, required | IP literals of the master. They form the never-block set. |
| `allowlist` | empty | CIDR prefixes that are never blocked. |
| `backend` | `nftables` | `nftables` (default), `iptables` or `ufw` (experimental). |
| `dry_run` | `false` in the code; `true` in the example | local dry run: the list is calculated and logged, but no firewall rule is written. |
| `dry_run_max_secs` | not set | optional upper limit of a dry run in seconds. |
| `dry_run_alarm_interval_secs` | `300` | how often the dry-run alarm is repeated. |
| `master_silence_secs` | `300` | without a valid control frame for this long, the enforcer falls back to its fail-safe. |
| `tick_secs` | `5` | work interval of the enforcer. |
| `protect_refresh_secs` | `60` | refresh of the protected addresses. |
| `state_dir` | `/var/lib/swarmblock-enforcer` | blocks and rollback protection. |
| `[ipc] socket_path` | `/run/swarmblock/enforcer.sock` | socket for the daemon. |
| `[ipc] peer_uid` | none, required | UID of the user of the daemon (`id -u swarmblock`). Only this UID may use the socket. |
| `[ipc] max_frame_bytes` | listen limit plus 1 MiB | largest message on the socket. |
| `[limits] max_set_entries` | `100000` | entries in the block set. |
| `[limits] max_parts` | `4096` | partial prefixes that the splitting of a block produces. |
| `[limits] max_wide_blocks` | `16` | administrative wide blocks that the enforcer enforces. |
| `[immediate] max_ttl_secs` | `3600` | longest lifetime of an immediate block. |
| `[immediate] rate_limit`, `rate_period_secs` | `20`, `60` | immediate blocks per period. |
| `[immediate] max_active` | `1000` | immediate blocks active at the same time. |
| `[binaries]` | `/usr/sbin/nft`, `ipset`, `iptables`, `ip6tables`, `ufw` | absolute paths of the tools. |

The enforcer's table in nftables is `inet swarmblock` with the sets `blocklist_v4` and `blocklist_v6`.

## Start the services

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service
sudo systemctl enable --now swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Expected output: `active` and `active`. If the daemon stops, read `sudo journalctl -u swarmblock-client.service -n 30 --no-pager`.

The state of the enforcer can be queried with the status command. It runs as the service user:

```sh
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Expected output: `dry run: active` (or `inactive` after switching it off). Without a running enforcer, the command prints
`cannot reach the enforcer at /run/swarmblock/enforcer.sock`.

After every change to `client.toml` or `enforcer.toml`, restart both services:
`sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service`.

You switch off the dry run by setting `dry_run = false`:

```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Check: `dry run: inactive` in the status. The dry-run switches of the master and of the zone are in [SETUP.md](SETUP.md),
chapter "Operation".

## Approval

A registered client is **pending** until an operator approves it. The approval is the decision to trust the client. It runs
on the master host with `swarmblockctl` (master guide, section "Register and approve a client"):

```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Without `--trust`, the client starts with the initial trust of the zone (0.1). Only after the approval does the daemon receive
the block list and the scenarios. A waiting client gets `401` from the master until you approve it.

## Scenario package

The daemon detects attacks only with a signed scenario package. The master provides the normal case: once the package is
distributed with `swarmblockctl scenario set`, every client receives it over the stream and stores it in `/var/lib/swarmblock`.
On the client you do not need to copy anything.

Check the journal after the distribution:

```sh
sudo journalctl -u swarmblock-client.service --no-pager | grep 'received scenarios' | tail -1
```

Expected output: `received scenarios count=8 version=<N>`.

Only for operation without distribution from the master do you place a locally signed package. The command for signing is
shown in the guide of the master. Copy the package with mode `0644` to `/etc/swarmblock/scenarios.pkg`, and set
`scenario_package = "/etc/swarmblock/scenarios.pkg"` in `client.toml`. On a client with `scenario_package`, the distribution
from the master is switched off. Remove the line to switch back; the client then takes the package of the master if it is
newer. A client never goes back to an older package.

If the package has mode `0600` (for example with `umask 077`), the client reports `permission denied`. Set `chmod 0644`.

## Log sources

Each source says what it reads. The scenario names the source with the same ID (`file:<path>`, `journald:<unit>`,
`syslog:<program>`, `docker:<name>`, `k8s:<name>`). A scenario sees only the lines of a source that is listed in its list
`sources`.

The daemon reads a log file **from the end**. Lines that were written before the start are not evaluated.

**Files.** Absolute paths. The service user must be able to read the file: the unit has the supplementary groups
`systemd-journal` and `adm`.

```toml
[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]
```

**journald.** systemd units. Lines that `logger` writes belong to no unit; for tests, use real log lines or the source
`syslog`.

```toml
[sources]
journald_units = ["ssh.service", "postfix.service"]
```

**Syslog.** A TCP receiver for remote hosts, optionally with TLS. `allowed_senders` must not be empty. Set certificate and key
together, or neither. `tls_pq_only = true` refuses classic TLS connections.

```toml
[sources.syslog]
listen = "0.0.0.0:6514"
allowed_senders = ["198.51.100.10"]
tls_cert_file = "/etc/swarmblock/syslog.crt"
tls_key_file = "/etc/swarmblock/syslog.key"
tls_client_ca_file = "/etc/swarmblock/senders-ca.pem"
tls_pq_only = true
```

Open the port only for the senders. `198.51.100.10` is an example.

**Docker.** Needs the group `docker` on the host and the unit `swarmblock-docker-reader.service`:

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

Each container entry names exactly one container (`name`) or selects containers with `label = "key=value"`. A label entry needs
a `source_name`. The scenario source is `docker:<source_name>`. Enable the reader:

```sh
sudo systemctl enable --now swarmblock-docker-reader.service
systemctl is-active swarmblock-docker-reader.service
```

Expected output: `active`. The reader fails with `216/GROUP` if Docker is not installed.

**The default scenarios do not read container logs.** Add the source to a copy and distribute it. The example adds the container
`nginx` to the three HTTP scenarios. Run it where `swarmblockctl` is set up (`<repository-path>` is the path of the source code):

```sh
sed 's#"file:/var/log/nginx/access.log"#"docker:nginx", &#' <repository-path>/scenarios/default.toml > ~/scenarios.toml
swarmblockctl scenario set ~/scenarios.toml --yes
```

Expected output: `scenario package version <N> set: 8 scenarios`. The log in the container must have the default format of nginx. If
nginx runs behind a reverse proxy, the first column holds the address of the proxy; read `scenarios/README.md` first.

**Kubernetes.** Reads the pod log files of the node (CRI log directory):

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

The scenario source is `k8s:<source_name>`. Check the path on your node before you use this source.

After every change to `client.toml`, restart the daemon (section "Start the services").

## Keys and certificates of the client

| Item | Lifetime | Renewal |
|---|---|---|
| Client certificate | `cert_validity` of the master, 7 days by default | automatic when `renew_remaining_fraction` (default one third) is left |
| Master key on the client (`master.pub`) | as long as the master CA | with a new CA you must enroll the client again |
| State `/var/lib/swarmblock` (keys, `state.db`) | permanent | do not renew; a client that loses its state enrolls again |

Back up `/etc/swarmblock` and `/var/lib/swarmblock` together. The passphrase of the master is not on the client.

## Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `unknown key <key>` (client, enforcer) | a key with a typo or in the wrong table | compare with the tables above |
| `error: service user swarmblock: ... unknown user swarmblock` (enrollment as root) | the users of the package are missing | install the package again, or run `systemd-sysusers` with the package file |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | the enforcer does not run, or the command runs as another user | start `swarmblock-enforcer.service`; run the status command with `sudo -u swarmblock` |
| `the enforcer needs CAP_NET_ADMIN` | the enforcer was started without the capability | start it through `swarmblock-enforcer.service` |
| Enforcer does not start, error at `master_endpoints` | `master_endpoints` is missing or names a host name | enter the IP address of the master as an IP literal |
| `scenario package: open ... permission denied` | the package file has mode `0600` | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, then restart the daemon |
| `scenario package: open ... (symlinks are refused)` | the path is a symbolic link | put a regular file at the path |
| `master.pub` present, enforcer reports an error reading it | the file has mode `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` |
| `master reachable`, then `enforcer did not accept the addresses` and a reconnect loop | the enforcer is missing | start the enforcer first |
| HTTP `401` from the master | the client waits for approval | normal until the approval |
| `heartbeat: /v1/heartbeat: HTTP 429` | the rate limit of the master | fix the loop first; the limit applies per client |
| `216/GROUP` at the Docker reader | Docker is not installed | install Docker and restart the reader |
| `dry_run_unrequested` (alarm) | the enforcer runs in dry run, the master did not ask for it | set `dry_run = false` and restart the enforcer |

More messages and alarms: [SETUP.md](SETUP.md), chapters "Operation" and "Troubleshooting".
