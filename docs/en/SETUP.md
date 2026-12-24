English | [Deutsch](../de/SETUP.md)

# swarmblock – Setup guide (Go version)

> **New setup, no upgrade.** The Go version does not upgrade the Rust version (0.1.2). A Go installation is a new
> setup: new keys, new database, and every client and bouncer enrolls again. Do not copy anything from a Rust
> installation (keys, database, `swarmblockd` configuration).

This guide is written as a list of commands. Copy them in order. Each step ends with the output to expect or a
check. Values in angle brackets such as `<master-host>` must be replaced with your own values before you run a
command. Keys and defaults come from the code: `internal/master/config.go`, `internal/client/config.go`,
`internal/enforce/config.go`, `internal/bouncer/config.go` and the command usage in `cmd/*/main.go`. How the parts work
together is explained in [ARCHITECTURE.md](ARCHITECTURE.md).

Contents:

1. [Overview](#1-overview)
2. [Getting the software](#2-getting-the-software)
3. [Master](#3-master)
4. [Administration](#4-administration)
5. [Zone, policy and enrollment token](#5-zone-policy-and-enrollment-token)
6. [Client](#6-client)
7. [Scenarios](#7-scenarios)
8. [Test attack](#8-test-attack)
9. [Operation](#9-operation)
10. [Bouncer](#10-bouncer)
11. [Peers, community master, access master](#11-peers-community-master-access-master)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Overview

### 1.1 What runs where

```
 Clients and bouncers                                    Administrators
 ┌──────────────────────────┐                            ┌──────────────────────────┐
 │ swarmblock-client daemon │ --- 7443 mutual TLS -----> │                          │
 │  (logs, detection)       │      signals, heartbeats,  │ swarmblock-master        │ <-- 8443, loopback
 │                          │      signed block lists    │  (scores, decisions,     │     swarmblockctl,
 │ swarmblock-enforcer      │ --- 7444 once, token ----> │   stores, lists)         │     panel
 │  (local, nftables)       │      enrollment            │                          │
 └──────────────────────────┘                            └──────────────────────────┘
                                                                 ^
 Remote bouncer (chapter 10) ----- 7443 / 7444 ------------------┘
 Monitoring ----- 9464 (metrics, loopback by default) ----> master
```

- A client daemon reads logs, detects attacks and sends signals to the master over port 7443 (mutual TLS).
- The master decides which addresses to block. It sends the signed block list back over the same connection.
- The enforcer is a separate process on the client host. It applies the list with nftables. It listens only on a Unix
  socket (`/run/swarmblock/enforcer.sock`), not on the network.
- Enrollment is the only use of port 7444. It takes one token and is not used again afterwards.
- Administration uses the admin API on port 8443. Keep it on loopback, or on an admin network with HTTPS.

### 1.2 Ports and directions

| Port | Where | Setting | Default in code | Who connects | Notes |
|---|---|---|---|---|---|
| 7443/tcp | master | `client_listen` | `0.0.0.0:7443` | clients, bouncers | mutual TLS with ML-DSA-65 client certificates |
| 7444/tcp | master | `enroll_listen` | `0.0.0.0:7444` | clients, bouncers | only during enrollment; server TLS, no client certificate |
| 8443/tcp | master | `admin_listen` | empty (no admin API) | administrators | this guide sets `127.0.0.1:8443` |
| 9464/tcp | master | `metrics_listen` | `127.0.0.1:9464` | monitoring | plain HTTP, loopback by default |
| 7443/tcp | client | `master.addr` | – | client daemon | outgoing connection to the master |
| (none) | client | `/run/swarmblock/enforcer.sock` | Unix socket | client daemon | local only, no network port |

Firewall: open 7443 and 7444 on the master for the client networks. Do not open 8443 or 9464 to the public network.
Allow no other inbound connection to the master.

The admin API and the metrics endpoint are plain HTTP when no certificate is configured, and then only on loopback.

### 1.3 Checklist

Work through the chapters in this order. Each line is one chapter.

- [ ] 2 Getting the software: packages, images or `make build`.
- [ ] 3 Master: passphrase, `master.toml`, `init`, start, check.
- [ ] 4 Administration: API token, `ctl.toml`, first user with two-factor code, panel, roles.
- [ ] 5 Zone, policy, enrollment token.
- [ ] 6 Client: package, `client.toml`, `enforcer.toml`, enrollment, services, approval.
- [ ] 7 Scenarios: sign the package, put it on the master, distribute it, or use a local package.
- [ ] 8 Test attack: block one test address and check it.
- [ ] 9 Operation: status, alarms, dry run, allowlists, suspend, backup, updates.
- [ ] 10 Bouncer (only if you use one).
- [ ] 12 Troubleshooting when something does not match the expected output.

Chapter 11 is for peering, the community master, the access master and joining a community. Skip it unless you need it.

### 1.4 Requirements

- **Operating system:** Linux with systemd for the systemd variant. Docker or Colima for the container variant.
  The client also runs on FreeBSD and Windows through the bouncer agent (chapter 10), not as a client daemon.
- **Architecture:** x86_64 or aarch64 (arm64) for the packages and the images.
- **Firewall:** nftables for the default backend. The package recommends it. The iptables/ipset and ufw backends need
  more tools that the package does not declare (see 6.4).
- **Time:** the host clocks of all machines must be synchronised (NTP or chrony). Lists and signals carry times, and
  signals older than `signal_window` (10 minutes by default) are refused. Check with `timedatectl status` and look for
  `System clock synchronized: yes`.
- **Docker variant:** Docker Engine with the Compose plugin (`docker compose version` prints a version).
- **Source build:** Docker only. The Makefile runs the Go toolchain in a container. Nothing is installed on the host.
- **Who needs root:** installation, enrollment (`swarmblock-client enroll` as root) and the firewall. The daemon, the
  master and the bouncer run as their own users.

---

## 2. Getting the software

There are four ways to get the software. Choose one:

| Way | Use it for | Section |
|---|---|---|
| Packages `swarmblock-client` (`.deb`, `.rpm`) | every client host | 2.1 |
| Packages `swarmblockctl` (`.deb`, `.rpm`) | admin workstation, with or without the client | 2.1 |
| Container images | master with Docker Compose | 2.2 |
| Binaries from `make build` | master with systemd, bouncer, or a client without packages | 2.3 |
| Client packages built from source | your own package repository | 2.4 |

Release tags are `v<VERSION>`. The current version is in `packaging/VERSION`. Check it:

```sh
cat packaging/VERSION
```

Expected output (at the time of writing):

```
0.3.0
```

Only the client prints its version (2.1); the other binaries print no version yet. For them, the version in the file name
of the packages and the tag of the images is the only version information.

### 2.1 Client packages from the Forgejo registry

The registry is `https://git.ar21.de/api/packages/sebleh/`. Packages appear there after the first release tag
(`v<VERSION>`) has been published. Until then the repositories are empty and return `404`. Check with:

```sh
curl -s -o /dev/null -w "%{http_code}\n" https://git.ar21.de/api/packages/sebleh/debian/dists/stable/Release
```

Expected output after the first release: `200`. Before the first release: `404`. Then build the packages yourself (2.4).

#### Debian and Ubuntu (apt)

Run as root or with `sudo`. Replace nothing; the values are the registry of this project.

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL -o /etc/apt/keyrings/swarmblock-forgejo.asc \
  https://git.ar21.de/api/packages/sebleh/debian/repository.key
echo "deb [signed-by=/etc/apt/keyrings/swarmblock-forgejo.asc] https://git.ar21.de/api/packages/sebleh/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/swarmblock.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

Check:

```sh
apt-cache policy swarmblock-client | head -3
```

Expected output: a line `Installed:` or `Candidate:` with the version of the package (for example `0.3.0-1`), and a
source line that names `git.ar21.de`.

#### Rocky, Alma, RHEL 9 (dnf)

The generated repository file of the registry sets `gpgcheck=1`. The `.rpm` files are not signed, so dnf would refuse
them. The file below therefore sets `gpgcheck=0` and keeps `repo_gpgcheck=1`, which checks the signed repository
metadata. Never set both to `0`.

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

Check:

```sh
rpm -q swarmblock-client
```

Expected output: `swarmblock-client-0.3.0-1.x86_64` (or `.aarch64`).

If `dnf` or `apt` reports a signature or checksum error, stop and check the key URL and the registry before you change
any setting. Both package managers refuse a changed index or a changed package; do not switch the checks off to get past
such an error.

The installed client reports its version with `swarmblock-client --version`; the output is `swarmblock-client` followed by the version of the package without the suffix `-1`.

#### Private registry or its own certificate authority

The registry above is public: no token and no extra certificate are needed. Two cases differ.

- Your own Forgejo uses a certificate from its own CA. Install that CA certificate first, then run the steps above
  with your host name. On Debian and Ubuntu: copy the certificate to `/usr/local/share/ca-certificates/` (the file
  name ends in `.crt`) and run `sudo update-ca-certificates`. On Rocky, Alma and RHEL: copy it to
  `/etc/pki/ca-trust/source/anchors/` and run `sudo update-ca-trust`.
- Your Forgejo has private packages. Without a token the registry then answers `401` or `404`. Create a personal
  access token of a user with read access to the packages, with the scope `read:package` only. Do not write it on a
  command line, because it ends up in the shell history. Put it into a file that only root can read, and edit the file
  in an editor, so that the token does not appear in the shell.

On Debian and Ubuntu, after the steps above (replace the host name if yours differs):

```sh
sudo install -d -m 0700 /etc/apt/auth.conf.d
sudo touch /etc/apt/auth.conf.d/swarmblock.conf
sudo chmod 0600 /etc/apt/auth.conf.d/swarmblock.conf
sudoedit /etc/apt/auth.conf.d/swarmblock.conf
```

The file has three lines. Replace `<user>` and `<token>` in the editor:

```text
machine git.ar21.de
login <user>
password <token>
```

On Rocky, Alma and RHEL, open `/etc/yum.repos.d/swarmblock.repo` with `sudoedit` and add these two lines to the section
`[swarmblock]`, with the same placeholders replaced. Then make the file readable by root only:

```text
username=<user>
password=<token>
```

```sh
sudo chmod 0600 /etc/yum.repos.d/swarmblock.repo
```

#### Upgrade with apt

```sh
sudo apt-get update
sudo apt-get install swarmblock-client
```

The install script restarts the services that run, and only those. Configuration, keys and users are kept. Services
that are stopped stay stopped.

#### Upgrade with dnf

```sh
sudo dnf upgrade --refresh swarmblock-client
```

`--refresh` reads the registry metadata again. Without it dnf may use metadata that is older than 48 hours and report
no new version.

#### Remove with apt

```sh
sudo apt-get remove swarmblock-client
```

Removal stops and disables the three services and removes the files of the package. It keeps `/etc/swarmblock`, the
state directories `/var/lib/swarmblock*` and the users, because they hold the keys.

#### Purge with apt

```sh
sudo apt-get purge swarmblock-client
```

The package has no configuration files of its own, so purge keeps the same files and users as remove. Delete them by
hand as described in the next section, and only when this client is no longer needed.

#### Delete the client state by hand

This deletes the configuration, the keys and the users of this client. The keys cannot be restored afterwards. Run it
only on a client that you retire:

```sh
sudo rm -rf /etc/swarmblock /var/lib/swarmblock /var/lib/swarmblock-enforcer
sudo userdel swarmblock-enforcer
sudo userdel swarmblock-docker
sudo userdel swarmblock
```

#### Remove with dnf

```sh
sudo dnf remove swarmblock-client
```

The same as the apt removal above, including what it keeps. dnf has no purge; delete the files named above by hand.

#### What the package installs

- `/usr/bin/swarmblock-client`
- the units `swarmblock-client.service`, `swarmblock-enforcer.service` and `swarmblock-docker-reader.service` in
  `/usr/lib/systemd/system/`
- `/usr/lib/sysusers.d/swarmblock.conf` and `/usr/lib/tmpfiles.d/swarmblock.conf`
- example configurations and licence files in `/usr/share/doc/swarmblock-client/`

It does not install `/etc/swarmblock/client.toml` or `enforcer.toml`. It starts no service. The install script creates
the users and directories and runs `daemon-reload`.

| User | Purpose |
|---|---|
| `swarmblock` | client daemon, group `swarmblock` |
| `swarmblock-enforcer` | enforcer; member of group `swarmblock`; socket mode 0660 in `/run/swarmblock` (0750) |
| `swarmblock-docker` | Docker log reader; gets the group `docker` only while it runs |

The master and the remote bouncer have their own users. They are created by their own installation (chapters 3 and 10),
not by the client package.

Check the users after installation:

```sh
id swarmblock && id swarmblock-enforcer
```

Expected output: two lines with `uid=` and `gid=`. The enforcer line contains `groups=` with `swarmblock`.

The Docker log reader needs the group `docker`. Install Docker before you start that unit. Without Docker the unit
fails with status `216/GROUP`.

#### swarmblockctl on an admin workstation

`swarmblockctl` has its own package. Install it on the workstation that administers the master, with or without the
client. It is available from `v0.2.1`. With the repository set up above:

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
```

The package installs only `/usr/bin/swarmblockctl` and the licence files in `/usr/share/doc/swarmblockctl/`. It has no
dependencies, starts no service and creates no user. Check:

```sh
swarmblockctl --help | head -n 1
```

Expected output: `usage: swarmblockctl [options] <command> [arguments] [options]`.

The install tests cover Debian 12, Debian 13, Ubuntu 24.04, Ubuntu 26.04 and Rocky Linux 9.

### 2.2 Container images

The images are pushed to `git.ar21.de/sebleh/` when a release tag is built. Two variants of the master exist:

| Image | Contents | Tag after a release | Local build tag |
|---|---|---|---|
| `git.ar21.de/sebleh/swarmblock-master` | master only, no panel | `0.3.0`, `latest` | `swarmblock-master:latest` |
| `git.ar21.de/sebleh/swarmblock-master` | master with the built-in web panel | `0.3.0-panel`, `panel` | `swarmblock-master:panel` |
| `git.ar21.de/sebleh/swarmblock-panel` | static panel behind nginx, port 8080 | `0.3.0`, `latest` | `swarmblock-panel:latest` |

Pull a release image (replace the version with the one in `packaging/VERSION`):

```sh
docker pull git.ar21.de/sebleh/swarmblock-master:0.3.0
```

Expected output ends with `Status: Downloaded newer image for git.ar21.de/sebleh/swarmblock-master:0.3.0` (or
`Image is up to date`).

Before the first release, build the images on your Docker host (2.3 explains the Docker requirements):

```sh
cd <repository-path>
make images
docker image ls swarmblock-master
```

Expected output: a row with `swarmblock-master` and tags `latest` and `panel`.

The Compose file in chapter 3.1 uses `MASTER_IMAGE` for the image name. The default is `swarmblock-master:latest`.

### 2.3 Build from source with `make`

Requirements on the build host: `git`, `make`, Docker (or Colima). Go is not needed on the host, because the Makefile
runs it in the image `golang:1.27.5-trixie`.

```sh
git clone --branch <branch> <repository-url> swarmblock
cd swarmblock
make check
make build
```

Replace `<branch>` with the branch you build (for example `go`) and `<repository-url>` with the repository URL. The
commands are run in the repository directory from now on; `<repository-path>` is that directory.

- `make check` runs `gofmt`, `go vet` and the tests. Expected output: the last line of the test output is `ok` for
  each package, and no line starts with `FAIL`.
- `make build` writes the static binaries for the Docker host platform to `dist/bin/`.

Check:

```sh
ls dist/bin
dist/bin/swarmblock-master; echo "exit=$?"
```

Expected output of the first command: the binaries `swarmblock-bouncer`, `swarmblock-client`, `swarmblock-master` and `swarmblockctl`. The second command prints the usage
text that starts with `usage: swarmblock-master <command>` and then `exit=1`. Exit code 1 without arguments is correct.

Install the binaries on the host where they will run. The paths match the systemd units in `packaging/systemd/`:

```sh
sudo install -m 0755 dist/bin/swarmblock-master /usr/bin/swarmblock-master
sudo install -m 0755 dist/bin/swarmblock-client /usr/bin/swarmblock-client
```

The master has no package. Install its unit from the repository as well (3.2.4). The bouncer is part of the same run: `make build` builds `swarmblock-bouncer` and `swarmblockctl` too. On an admin workstation install `swarmblockctl` from the packages (2.1) instead.

### 2.4 Client packages built from source

Use this when you run your own package repository, or when you want the `.deb` and `.rpm` of your own build.

```sh
cd <repository-path>
make client-packages
make client-packages-test
ls dist/client-packages
```

Expected output of the last command: eight files, the `.deb` and the `.rpm` of `swarmblock-client` and of `swarmblockctl`,
named `swarmblock-client_<VERSION>-1_<arch>.deb`, `swarmblock-client-<VERSION>-1.<arch>.rpm`,
`swarmblockctl_<VERSION>-1_<arch>.deb` and `swarmblockctl-<VERSION>-1.<arch>.rpm`, for `x86_64` and `aarch64`. The tests
print no `FAIL` line.

Install a package file on a test host. Unlike `dpkg -i` and `rpm -i`, these commands also install the dependencies
(`systemd`, and the recommended `nftables`):

```sh
sudo apt-get install ./dist/client-packages/swarmblock-client_<VERSION>-1_<arch>.deb    # Debian, Ubuntu; arch amd64 or arm64
sudo dnf install ./dist/client-packages/swarmblock-client-<VERSION>-1.<arch>.rpm         # Rocky, Alma, RHEL; arch x86_64 or aarch64
```

Tests: `make client-packages-install-test` installs the packages in `debian:12-slim` and `rockylinux:9` containers.
`make client-packages-repo-test` runs the whole way of 2.1 in containers: a local Forgejo with the test owner and
token, Debian 12, Ubuntu 24.04 and Rocky Linux 9 guests with systemd, the installation with the commands of this guide,
a changed index or package that must be refused, the upgrade and the removal. It needs Docker, pulls the guest images
if they are missing and takes several minutes.

---

## 3. Master

The master holds the CA, the signing key and the database. It runs as its own user `swarmblock-master` with the state
directory `/var/lib/swarmblock-master`. It never runs as root: `init`, `token create`, `api-token create`, `scenario sign`
and `peer export` run as that user (`sudo -u swarmblock-master ...`, or `systemd-run` with `User=`). The client's state
(`/var/lib/swarmblock`) is separate, so a host may run both, although a separate host is the simpler setup.

Choose one variant. Both use the same `master.toml` keys (3.3) and the same `init`:

- **3.1 Docker Compose:** the container image with the Compose file of the repository.
- **3.2 systemd:** the binary and the hardened unit on a Linux host.

### 3.1 Master with Docker Compose

The Compose file is `packaging/docker-compose.yml` in the repository. It starts the master with the keystore
passphrase as a Docker secret. Work in a separate directory, so that the repository stays unchanged.

#### 3.1.1 Directory and passphrase

Replace `<repository-path>` with the path of your checkout (2.3).

```sh
mkdir -p ~/swarmblock-master/config ~/swarmblock-master/secrets
cp <repository-path>/packaging/docker-compose.yml ~/swarmblock-master/docker-compose.yml
cd ~/swarmblock-master
chmod 0700 secrets
openssl rand -base64 32 > secrets/keystore_passphrase
sudo chown 65532:65532 secrets/keystore_passphrase
chmod 0600 secrets/keystore_passphrase
ls -ln secrets/keystore_passphrase
```

Expected output of the last command: `-rw------- 1 65532 65532 ... secrets/keystore_passphrase`.

The master image runs as UID 65532. That user must own the secret file, otherwise the container cannot read it.
**Keep a copy of the passphrase in your password manager. If it is lost, the keys and the database cannot be opened
again, and every client must enroll again.** The passphrase must have at least 16 characters.

#### 3.1.2 `master.toml` for the container

Create `~/swarmblock-master/config/master.toml`. The paths inside the container are fixed: the secret is at
`/run/secrets/keystore_passphrase`, and the state is in the volume `/var/lib/swarmblock`.

```sh
cd ~/swarmblock-master
cat > config/master.toml <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock"
passphrase_file = "/run/secrets/keystore_passphrase"
server_names = ["master.example.org"]
enroll_public_endpoint = "master.example.org:7444"
TOML
grep -c "" config/master.toml
```

Expected output: `5`. Replace `master.example.org` with the name that the clients use to reach the master. The name must be
in `server_names`. The keys that are not listed take their defaults (3.3). Inside the container, the defaults listen on
`0.0.0.0:7443` and `0.0.0.0:7444`, which the Compose file publishes.

#### 3.1.3 Image, init and start

Set the image name. Use the release image, or the image you built in 2.2 (`swarmblock-master:latest`):

```sh
export MASTER_IMAGE=git.ar21.de/sebleh/swarmblock-master:0.3.0
# or, for a local build:
# export MASTER_IMAGE=swarmblock-master:latest
docker compose config --quiet && echo "compose file ok"
docker compose run --rm master init --config /etc/swarmblock/master.toml
echo "exit=$?"
docker compose up -d master
docker compose ps
docker compose logs --tail 5 master
```

Expected output:

- `compose file ok`
- `exit=0` after `init`
- `docker compose ps` lists the service `master` with state `running`
- the log lines contain `master running` with `master=master-1`

A second `init` must fail with `master already initialised`. Run `docker compose run --rm master init ...` only once.

The Compose file publishes `7443` and `7444` to all interfaces and the admin port `8443` to `127.0.0.1` only. The admin
API is not part of the minimal configuration. Chapter 4 adds it. It needs a certificate file inside the container, and
Compose mounts only `master.toml` and the secret, so you must add the certificate mounts to your working copy of
`docker-compose.yml` (4.5).

### 3.2 Master as systemd service

#### 3.2.1 Users, directories and passphrase

Install the users and directories of the packages. Run this in the repository directory, on the master host:

```sh
cd <repository-path>
sudo install -m 0644 packaging/sysusers.d/swarmblock.conf /usr/lib/sysusers.d/swarmblock.conf
sudo install -m 0644 packaging/tmpfiles.d/swarmblock.conf /usr/lib/tmpfiles.d/swarmblock.conf
sudo systemd-sysusers swarmblock.conf
sudo systemd-tmpfiles --create swarmblock.conf
id swarmblock-master
sudo install -d -m 0700 -o swarmblock-master -g swarmblock-master /var/lib/swarmblock-master
```

Expected output of `id`: a line with `uid=` and `gid=` for `swarmblock-master`. The last command creates the state
directory for the first `init`; the unit creates it by itself at each start.

Create the keystore passphrase. **Keep a copy in your password manager (see 3.1.1).** The passphrase must have at least
16 characters.

```sh
sudo install -d -m 0755 /etc/swarmblock
openssl rand -base64 32 | sudo tee /etc/swarmblock/passphrase >/dev/null
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/passphrase
sudo chmod 0600 /etc/swarmblock/passphrase
sudo ls -l /etc/swarmblock/passphrase
```

Expected output: `-rw------- 1 swarmblock-master swarmblock-master ... /etc/swarmblock/passphrase`. The file must belong to the
master's user and must not be readable by group or others (mode `600`). The master refuses any other mode.

#### 3.2.2 `master.toml`

Create `/etc/swarmblock/master.toml`. Replace `master.example.org` with the name that clients use to reach the master.

```sh
sudo tee /etc/swarmblock/master.toml >/dev/null <<'TOML'
master_id = "master-1"
data_dir = "/var/lib/swarmblock-master"
passphrase_file = "/etc/swarmblock/passphrase"
server_names = ["master.example.org"]
enroll_public_endpoint = "master.example.org:7444"
TOML
sudo chmod 0644 /etc/swarmblock/master.toml
sudo grep -c "" /etc/swarmblock/master.toml
```

Expected output: `5`. All other keys take their defaults (3.3). Add `admin_*` keys in chapter 4 when you want the admin API.

#### 3.2.3 Initialise (once)

`init` creates the CA, the signing key and the database. It refuses to run again on an initialised data directory,
because a second CA would orphan every certificate that was issued. Run it as the master's user, so that the files get
the right owner. The subcommand comes first; a flag before it is refused:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml
echo "exit=$?"
sudo ls /var/lib/swarmblock-master /var/lib/swarmblock-master/keys
```

Expected output: `exit=0`. The listing shows `master.db` and the directory `keys` with `ca.key` and `signing.key` in it.

A second run must fail:

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml; echo "exit=$?"
```

Expected output: `swarmblock-master: master already initialised` and `exit=1`.

#### 3.2.4 Start

Install the hardened unit from the repository and start it:

```sh
cd <repository-path>
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/swarmblock-master.service
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master.service
systemctl is-active swarmblock-master.service
sudo ss -ltn | grep -E ':(7443|7444|9464)\s'
journalctl -u swarmblock-master.service -n 5 --no-pager
```

Expected output:

- `active`
- three `LISTEN` lines for `*:7443` and `*:7444` (all addresses, IPv4 and IPv6) and `127.0.0.1:9464`
- a log line `master running` with `master=master-1`

The listeners open shortly after the start. If they are missing at the first check, repeat `ss` after two seconds.

If the state is not `active`, read `journalctl -u swarmblock-master.service -n 50 --no-pager` and go to chapter 12.

The unit runs the master as user `swarmblock-master` and reads `/etc/swarmblock/master.toml`. The unit also has a
`LoadCredential` line for the passphrase. It is not used, because `passphrase_file` is set in `master.toml`.

### 3.3 Keys of `master.toml`

From `internal/master/config.go`. Unknown keys are refused. Durations take Go syntax (`10m`, `1h`) or whole days with
`d` (`7d`).

| Key | Default | Meaning |
|---|---|---|
| `master_id` | none, required | ID of this master, `[a-z0-9-]`, 1 to 64 characters. |
| `data_dir` | none, required | Directory of `master.db` and of the keys in `keys/`. |
| `passphrase_file` | empty | File with the keystore passphrase (owner the service user or root, mode 0600 or stricter). Empty: the systemd credential `keystore-passphrase` in `$CREDENTIALS_DIRECTORY`. |
| `client_listen` | `0.0.0.0:7443` | Listener for clients and bouncers (mutual TLS). |
| `enroll_listen` | `0.0.0.0:7444` | Listener for enrollment (server TLS, one-time tokens). |
| `metrics_listen` | `127.0.0.1:9464` | Metrics, plain HTTP `GET /metrics`. Outside loopback, `metrics_token_file` is required. |
| `metrics_token_file` | empty | Bearer token for `/metrics`. Required when `metrics_listen` is not loopback. |
| `server_names` | `["localhost", "127.0.0.1"]` | Names and addresses in the server certificate. |
| `enroll_public_endpoint` | `localhost:7444` | `host:port` of the enrollment listener as clients reach it. It goes into the token. Its host must be in `server_names`. |
| `admin_networks` | empty | CIDR prefixes that are never blocked (the master's own networks). |
| `admin_listen` | empty (no admin API) | Address of the admin API. On loopback without certificate it is plain HTTP. Any other address needs `admin_cert_file` and `admin_key_file`, and the source must be allowed by `admin_allowed_networks`. |
| `admin_cert_file`, `admin_key_file` | empty | Certificate and key of the admin API. Set both or none. |
| `admin_panel_dir` | empty | Directory with the built web panel, served by the admin listener. |
| `admin_allowed_origins` | empty | Origins (`https://host:port`) that may log in and write. |
| `admin_allowed_networks` | empty | CIDR prefixes that may use a non-loopback `admin_listen`. |
| `admin_allowed_sources` | empty (loopback and `admin_allowed_networks`) | CIDR prefixes of the addresses that may connect to the admin API. |
| `admin_trusted_proxies` | empty | CIDR prefixes of proxies whose `X-Forwarded-For` header counts. |
| `operator_id` | empty | Operator name in peer offers (chapter 11). |
| `peer_listen`, `peer_endpoint` | empty | Federation listener and its address as peers reach it (chapter 11). |
| `cert_validity` | `7d` | Lifetime of client and bouncer certificates. They are renewed when a third of the lifetime is left. |
| `list_validity` | `1h` | `valid_until` of signed block lists and control frames. |
| `signal_window` | `10m` | Signals whose `observed_at` is further from now than this are refused. |
| `dedup_window` | `1h` | How long signal IDs of one client are remembered against replay. |
| `dedup_capacity` | `10000` | Signal IDs remembered per client. Beyond it, signals are refused. |
| `max_admin_wide_ttl` | `7d` | Longest life of an admin-wide block (a block on a prefix wider than one address). |
| `max_wide_blocks` | `100` | Admin-wide blocks allowed. `0` allows none. |
| `log_keep` | `100000` | Change-log entries kept per zone. |
| `max_concurrent_handshakes` | `16` | TLS handshakes at the same time per listener (1 to 65536). |
| `max_connections` | `512` | Open connections per listener. |
| `max_connections_per_ip` | `32` | Open connections per address (IPv6: per /64). Must not exceed `max_connections`. |
| `max_streams_per_client` | `2` | Streams per client. A new stream ends the oldest one. |
| `max_streams_total` | `20000` | Streams in total. Beyond it, new streams get `429`. |
| `audit_retention` | `365d` | How long audit entries are kept. |

Block `[limits]`: rate limits per client and per source address, all above zero.

| Key | Default | Meaning |
|---|---|---|
| `signals_per_minute`, `signals_burst` | `120`, `30` | signal uploads |
| `heartbeat_per_minute`, `heartbeat_burst` | `12`, `4` | heartbeats |
| `stream_per_minute`, `stream_burst` | `12`, `4` | opening of block-list streams |
| `renew_per_minute`, `renew_burst` | `6`, `3` | certificate renewals |
| `enroll_per_minute`, `enroll_burst` | `6`, `3` | enrollment attempts |

Block `[[known_services]]` (optional, chapter 9.4):

| Key | Meaning |
|---|---|
| `name` | `[a-z0-9-]`, unique, at most 48 characters |
| `scope` | `global` (its entries go into the allowlist of every zone) or `community` (protects locally only) |
| `urls` | at least one `https://` address of a network list from the vendor |

### 3.4 Check the master

| Check | Command | Expected |
|---|---|---|
| Running | `systemctl is-active swarmblock-master.service` (3.2) or `docker compose ps` (3.1.1) | `active` or `running` |
| Client listener | `sudo ss -ltn \| grep :7443` (systemd) | one `LISTEN` line |
| Enrollment listener | `sudo ss -ltn \| grep :7444` (systemd) | one `LISTEN` line |
| Metrics | `curl -s http://127.0.0.1:9464/metrics \| grep -m 1 '^# HELP swarmblock_'` (systemd) | one line starting with `# HELP swarmblock_`; values appear below it after the first event |

The Docker variant publishes only 7443 and 7444; metrics stay inside the container.

---

## 4. Administration

The admin API runs on the master. `swarmblockctl` and the web panel use it. Install `swarmblockctl` on the workstation first (2.1). The master is the only place where the
database is, so the first API token is created on the master host with the master's own command. Every later
administration goes through the API.

### 4.1 First API token (on the master host)

Create an admin token with 30 days of validity. The command prints the token once. Copy it at once.

```sh
sudo -u swarmblock-master /usr/bin/swarmblock-master api-token create --config /etc/swarmblock/master.toml --name bootstrap --ttl 720h
echo "exit=$?"
```

Expected output: one line that starts with `swbt1.`, then `exit=0`. Use `/usr/local/bin/swarmblock-master` if you built the
binary and did not install it (2.3). Move the token to the workstation that runs `swarmblockctl` and store it there with
mode 0600:

```sh
install -d -m 0700 ~/.config/swarmblock
install -m 0600 /dev/null ~/.config/swarmblock/admin.token
# open the file in an editor and paste the one line that starts with swbt1., then save
```

Check the mode. `swarmblockctl` refuses a token file that is readable by group or others:

```sh
ls -l ~/.config/swarmblock/admin.token
```

Expected output: `-rw------- ... admin.token`.

The token has the role `admin` and the scope `master`. It is an API token, not a user. You can revoke it later with
`swarmblockctl api-token revoke <token-id>` after the first panel user exists (4.4). List the tokens with
`swarmblockctl api-token list`.

Transfer the token only over a secure channel (for example `scp` over an SSH connection you trust). Never paste it into
a chat, a ticket or a log.

### 4.2 `ctl.toml` on the workstation

`swarmblockctl` reads `~/.config/swarmblock/ctl.toml` by default. Keys: `url`, `ca` and `token_file`. Create the file:

```sh
cat > ~/.config/swarmblock/ctl.toml <<'TOML'
url = "https://master.example.org:8443"
token_file = "/home/<user>/.config/swarmblock/admin.token"
# ca = "/home/<user>/.config/swarmblock/admin.crt"   # only if the certificate is not from a public CA
TOML
```

Replace `<user>` with your user name, and the URL with the address of the admin listener (4.3). Without a certificate
(loopback only), use `url = "http://127.0.0.1:8443"`. `url` must be `https://` for every other address.

Check the connection:

```sh
swarmblockctl zone list; echo "exit=$?"
```

Expected output: the header `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` (with zones below it, or alone when there is no zone
yet) and `exit=0`.

On the master host itself, without the workstation file, the same check works with flags:

```sh
swarmblockctl --url https://master.example.org:8443 --ca ~/.config/swarmblock/admin.crt --token-file ~/.config/swarmblock/admin.token zone list
```

The flags are `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` and `--yes`. Command help:

```sh
swarmblockctl --help
```

The help lists every command. Destructive commands ask for confirmation. `--yes` skips the question; use it only in
scripts that you have tested.

### 4.3 Admin listener and certificate

The admin API has three modes, set in `master.toml`:

| Mode | Keys | Use |
|---|---|---|
| Loopback, plain HTTP | `admin_listen = "127.0.0.1:8443"` | administration on the master host (4.1, 4.2) |
| HTTPS on a network | `admin_listen` on an address of the admin network, `admin_cert_file`, `admin_key_file`, `admin_allowed_networks` | administration from the admin network, with a certificate |
| Panel built into the master | as HTTPS, plus `admin_panel_dir` and `admin_allowed_origins` | web panel from the same origin (4.5) |

Rules that the master checks at start:

- A non-loopback `admin_listen` must be an address **inside** `admin_allowed_networks`. `0.0.0.0` is not inside a
  prefix, so give the address of the interface, for example `10.10.0.5:8443`.
- A non-loopback `admin_listen` needs `admin_cert_file` and `admin_key_file`. Plain HTTP is only allowed on loopback.
- `admin_cert_file` and `admin_key_file` are set together or not at all.
- The source address of each request must be inside `admin_allowed_sources`, or, if that is empty, loopback or
  `admin_allowed_networks`.

The certificate is an ordinary certificate for the name of the master, for example from your CA or from a public CA.
The internal CA of swarmblock issues ML-DSA certificates for clients only, and browsers do not accept them. To create a
test certificate (not for production), run on the master host:

```sh
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -keyout /etc/swarmblock/admin.key -out /etc/swarmblock/admin.crt \
  -subj "/CN=master.example.org" -addext "subjectAltName=DNS:master.example.org"
sudo chown swarmblock-master:swarmblock-master /etc/swarmblock/admin.key
sudo chmod 0600 /etc/swarmblock/admin.key
sudo openssl x509 -in /etc/swarmblock/admin.crt -noout -subject -enddate
```

Expected output: `subject=CN = master.example.org` and `notAfter=` a date one year ahead. Copy `admin.crt` to the
workstation as `admin.crt` and set `ca` in `ctl.toml` to it. A self-signed certificate is checked only through `ca`.

The admin API is an external path (browser): it prefers the key exchange with X25519MLKEM768, but accepts classical connections and counts them in a metric. `swarmblockctl` offers only X25519MLKEM768 and aborts if the server does not agree to it. Check with a successful `zone list` over `https://`.

The admin block of `master.toml` for the HTTPS variant (replace the addresses):

```toml
admin_listen = "10.10.0.5:8443"
admin_cert_file = "/etc/swarmblock/admin.crt"
admin_key_file = "/etc/swarmblock/admin.key"
admin_allowed_networks = ["10.10.0.0/24"]
admin_allowed_origins = ["https://master.example.org:8443"]
```

After you change `master.toml`, restart the master: `sudo systemctl restart swarmblock-master.service`. Then check:

```sh
sudo ss -ltn | grep ':8443'
swarmblockctl --url https://master.example.org:8443 zone list
```

Expected output: one `LISTEN` line for the address you set, and the zone table.

### 4.4 First panel user and two-factor code

Panel users are separate from API tokens. Each user has a password and a TOTP secret. Every login needs the password and a
six-digit code from the authenticator app.

Keep the password (at least 12 characters) in your password manager: there is no command that resets it. Write it into a file that only you can read, then create the user:

```sh
install -m 0600 /dev/null ~/.config/swarmblock/password.txt
# write the password into the file, then:
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Expected output: a line that says the TOTP secret is shown only once, the `otpauth://totp/...` URI and the line
`totp_secret: <base32 secret>`. Add the secret to an authenticator app now. The secret is not shown again.

- The user name is `[a-z0-9._-]`, 1 to 64 characters.
- Roles and scopes: section 4.6.
- If the authenticator device is lost, an admin resets the secret: `swarmblockctl user totp-reset alice`. The new secret
  is shown once.
- Disable a user without deleting it: `swarmblockctl user disable alice`. Enable it again with `user enable`.

Check the login with the API (replace the values, the code is the six digits from the app). The response contains the
user name and the role:

```sh
curl -s -X POST https://master.example.org:8443/api/v1/session/login \
  --cacert ~/.config/swarmblock/admin.crt \
  -H 'Origin: https://master.example.org:8443' \
  -H 'Content-Type: application/json' \
  -d '{"name":"alice","password":"<password>","totp_code":"<six digits>"}'
```

Expected output: a JSON object with `"name":"alice"` and `"role":"admin"`. Remove `--cacert` if the certificate is from a
public CA. Write requests need the header `Origin`; it must be listed in `admin_allowed_origins`, otherwise the master answers `403`. Use the browser for the panel (4.5), not this command, for daily work.

Once the user works, revoke the bootstrap token so that only personal logins remain:

```sh
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` is the value of the column `TOKEN-ID` in the list (it has no `swbt1.` prefix). Confirm the question with `y`.

### 4.5 Web panel

The panel is the same application in both variants. It needs the same origin as the API, because the master checks the
`Origin` header of every write request against `admin_allowed_origins`.

**Variant A: built into the master (recommended).** The master serves the panel files from `admin_panel_dir` on the admin
listener. Use the image variant `swarmblock-master:panel` (2.2), or the systemd binary with the panel files installed in
`/usr/share/swarmblock/panel`. Add to `master.toml`:

```toml
admin_panel_dir = "/usr/share/swarmblock/panel"
```

Open `https://master.example.org:8443/` in the browser and log in with the user from 4.4. The browser must trust the certificate (4.3). The delivery can be checked without a browser:

```sh
curl -s --cacert ~/.config/swarmblock/admin.crt https://master.example.org:8443/ | grep -o '<title>[^<]*</title>'
```

Expected output: `<title>swarmblock Webpanel</title>`.

**Variant B: static panel behind a reverse proxy with TLS.** The image `swarmblock-panel` (nginx) serves the static files on
port 8080 on loopback. A TLS reverse proxy in front of it serves the panel and forwards `/api/v1` to the admin listener.
The Compose profile starts it: `docker compose --profile nginx-panel up -d panel`. The nginx image does not forward the API
by itself. The proxy example in `web/README.md` (Caddy and nginx) shows the forwarding. In `master.toml`:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]               # the address of the proxy
admin_allowed_origins = ["https://panel.example.org"] # exactly the origin the browser sees
```

The client address for the audit log comes from `X-Forwarded-For` only when the connection comes from an address in
`admin_trusted_proxies`. The panel and the API must have the same origin in the browser; a different origin is refused.


### 4.6 Roles and scopes

Every user and every API token has a role and a scope.

| Role | May do |
|---|---|
| `viewer` | read zones, clients, decisions, statistics, master dry-run state, known services, health and own session |
| `operator` | viewer, and in the zone: approve, suspend, unsuspend, remove and set dry-run of clients (`client` commands), create enrollment tokens, block and allow addresses, remove decisions, read and change the zone allowlist, read the policy |
| `admin` | operator, and: create zones, change policies, switch zone and master dry-run, switch client dry-run, change the global allowlist, confirm known services, users, API tokens, audit log, set the starting trust of a client on approval |

The scope limits the role:

- `master`: all zones, and the master-wide functions (users, tokens, audit log, global allowlist, master dry-run)
- `zone:<id>`: only that zone; master-wide functions are refused

Create a zone operator, for example for a team that only manages one zone:

```sh
swarmblockctl user create --name bob --role operator --scope zone:default --password-file ~/.config/swarmblock/password.txt
```

Use the same password-file procedure as in 4.4. Removing a user ends its sessions. Disabling it does too.

---

## 5. Zone, policy and enrollment token

A zone is a group of clients that vote together. Clients in one zone see the same blocks. Use one zone per
security domain. The zone ID is `[a-z0-9-]`, and `master` and `global` are reserved.

### 5.1 Create the zone

```sh
swarmblockctl zone create default
swarmblockctl zone list
```

Expected output of the first command: `zone 'default' created`. The list shows the zone with `DRY-RUN false` and
`VERSION 0`. A zone is created with the default policy. To start with your own policy, give a file:
`swarmblockctl zone create default --policy policy.json`.

### 5.2 The default policy

Read the policy of a zone as JSON:

```sh
swarmblockctl zone policy get default
```

Expected output: a JSON object. The values that decide when a block happens are:

| Key | Default | Meaning |
|---|---|---|
| `t_local` | `3` | score a block needs |
| `k_tiers` | `[{min_clients 0, k 1}, {5, 2}, {20, 3}]` | number of distinct clients that must report the address (`k`), by the number of active clients |
| `k_hysteresis` | `2` | k falls back only when the client count drops this far below a tier |
| `window_secs` | `3600` | observations older than this do not count |
| `min_span_secs` | `300` | the first and the last observation of an address must be at least this far apart |
| `per_client_cap` | `2` | the most one client can add to the score |
| `dedup_bucket_secs`, `max_count_per_bucket` | `300`, `3` | one client counts at most 3 events per address, scenario and 5-minute bucket |
| `scenarios` | the eight scenarios of the standard package, weight 1 (table in 7.2) | weight and decay of each scenario |
| `trust.initial_trust` | `0.1` | trust of a new client |
| `max_trust` | `0.9` | highest trust a client can reach |
| `new_client_trust_threshold` | `0.3` | at least one client must have this trust |
| `allow_single_client` | `false` | blocks with one client are allowed when `true` (5.3) |

Scenario names must exist in the policy. A signal with a scenario name that the policy does not know is refused. The
scenario names of the standard package (chapter 7) and the policy names must match; the standard policy knows all eight names of the standard package (table in 7.2).

**When does a block happen?** The master blocks an address when all four conditions hold:

1. The score of the address is at least `t_local` (3).
2. At least `k` distinct clients have seen it, where `k` is 1 with fewer than 5 active clients, 2 with 5 to 19, and 3
   with 20 or more.
3. The first and the last observation of the address are at least 300 seconds apart.
4. At least one client that reported it has trust of at least 0.3.

The score is the sum over the clients of `min(events, per_client_cap) × trust`. A client's events count at most 3 per 5
minutes and scenario, and decay with the half-life of the scenario. With the defaults:

- One client can add at most `2 × 0.9 = 1.8`. **One client alone never reaches 3 with the default policy.**
- Two clients with trust 0.9 that both report the address reach `3.6`, and the block happens after 5 minutes of
  observations.
- Clients that start with the initial trust 0.1 add only `0.2` each. Their trust grows only slowly with confirmations, so
  a new zone does not block for a long time unless you approve the clients with a higher starting trust.

Set the starting trust of each client when you approve it (5.4), for example `--trust 0.9`.

### 5.3 One client: `allow_single_client`

A zone with one client only blocks when the policy allows it. The policy check refuses `allow_single_client: true` unless
one client can reach `t_local` alone: `max_trust × per_client_cap` must be at least `t_local`. With the default cap of 2 the
check fails with the message `max_trust * per_client_cap (1.8) must reach t_local (3)`. 

Change the policy in three steps: read it, edit the two keys, set it. The sed commands change the default values to the
single-client values:

```sh
swarmblockctl zone policy get default > policy.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' policy.json > policy-single.json
swarmblockctl zone policy set default policy-single.json
```

Expected output: `policy of zone 'default' set` (after you confirm the question with `y`, or with `--yes`). With the cap of 4 one
client can reach `0.9 × 4 = 3.6`. The address must still be seen for 5 minutes (condition 3), so one client needs at least two
bursts of events that are 5 minutes apart. Chapter 8 does exactly that.

Keep the single-client policy only while you have one client. Restore the default when the second client is approved:
`swarmblockctl zone policy set default policy.json` with the original file.

Check that the policy is stored:

```sh
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap)"'
```

Expected output: the two lines with the values you set.

### 5.4 Enrollment token and approval

A client needs a one-time token to enroll. An operator creates it for a zone:

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Expected output: a line `token is valid once; transfer it to the host out-of-band`, then one line that starts with
`swbe1.`. Copy the `swbe1.` line only. Use `--kind bouncer` for a remote bouncer (chapter 10). `--ttl` is at most seven days
(`15m`, `1h`, `7d`).

- The token is valid once and until its time is up.
- The token contains `enroll_public_endpoint` of the master, the zone and the kind. Clients check the server certificate
  against the host of that endpoint.
- Transfer it out of band: a secure copy, a password manager, or an encrypted message. Never in a ticket or a chat.
- Store it in a file with mode 0600 on the client, and delete it after enrollment (6.3).

A client that enrolls is **pending** until an operator approves it. Approval is the decision to trust the client:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: the list shows the client with `STATUS pending`. After the approval the command prints `client '<id>'
approved` and the block counts. `--trust` is an admin action; the value must be above 0 and at most `max_trust` (0.9 by
default). Without `--trust` the client starts with the zone's `initial_trust` (0.1).

The client ID is the first column of `client list`. The `--expect-address` option refuses the approval when the client
comes from another address than the one you reviewed.

---

## 6. Client

A client host runs two services and, when it reads Docker logs, a third one:

- `swarmblock-client.service`: the daemon. It reads the log sources, detects attacks with the scenarios, sends signals to
  the master and receives the signed block lists.
- `swarmblock-enforcer.service`: the enforcer. It runs as its own user with the capability `CAP_NET_ADMIN` only, and applies
  the block list with nftables. The daemon starts only together with it.
- `swarmblock-docker-reader.service`: reads Docker container logs for the daemon. Only with the Docker source (6.7).

Run every command of this chapter on the client host, as root (or with `sudo`).

### 6.1 Check the installation

Chapter 2.1 installed the package. Check the users, the units and the nftables binary:

```sh
id swarmblock-enforcer
systemctl cat swarmblock-client.service | head -3
nft --version
```

Expected output: the enforcer user with `groups=` including `swarmblock`; the first lines of the unit file starting with
`# /lib/systemd/system/swarmblock-client.service`; and a version line such as `nftables v1.0.9 (...)`.

If `nft` is missing, install the `nftables` package with your package manager. The package recommends it, so it is
normally there.

### 6.2 `client.toml`

Create `/etc/swarmblock/client.toml`. Replace `master.example.org` with the name of the master (the same name as in its
`server_names`). `allowlist` lists the networks you never want to block from this client (your own networks, the
management network). The minimal file below starts a client that reads the SSH log.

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

Expected output: `10`. Replace `192.0.2.0/24` with your own networks, or remove the line and use `allowlist = []` (the key
may be omitted).

- `url` is `https://host[:port]` only. Its host is the TLS server name that the master certificate must contain. `addr` is
  the `host:port` that the client connects to. They can differ, for example when the name resolves to another address.
- `journald_units` names the systemd units. Write them with `.service` as in the example. The source ID is the unit
  without `.service`, which matches the scenarios (`journald:ssh`). On Debian and Ubuntu the SSH service is `ssh.service`, on Rocky, Alma and RHEL `sshd.service`.
- Without a source the daemon detects nothing. Add the sources you need (6.7 lists them all).

Keys of `client.toml` (from `internal/client/config.go`). Unknown keys are refused. Defaults apply to omitted keys.

| Key | Default | Meaning |
|---|---|---|
| `state_dir` | none, required | State database `state.db` and keys (`keys/`). The unit creates it as `/var/lib/swarmblock`. |
| `service_user` | `swarmblock` | User that runs the daemon. Root enrollment hands the state to this user. |
| `master_key_file` | `/etc/swarmblock/master.pub` | Pinned master public key. Written by enrollment (6.3). |
| `enforcer_socket` | `/run/swarmblock/enforcer.sock` | Socket of the enforcer. Must be absolute. |
| `scenario_package` | empty | Local signed package (7.5). When it is set, the package from the master (7.4) is ignored. |
| `allowlist` | empty | CIDR prefixes never blocked by detection. |
| `trusted_proxies` | empty | CIDR prefixes whose `X-Forwarded-For` header is read by the detection. |
| `batch_interval_secs` | `2` | Signals are sent in batches; 1 to 5 seconds. |
| `batch_max` | `100` | Signals per batch; 1 to 500. |
| `[master] url` | none, required | `https://host[:port]`, no path, no user name. |
| `[master] addr` | none, required | `host:port` that is dialled. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Backoff of the reconnection. |
| `[master] heartbeat_interval_secs` | `30` | Heartbeat to the master. |
| `[master] renew_remaining_fraction` | `0.3333` | Certificate renewal when this fraction of the lifetime is left. Between 0 and 1. |
| `[sources] files` | empty | Absolute paths of log files to read (6.7). |
| `[sources] journald_units` | empty | systemd units to read through `journalctl`. |
| `[sources] journalctl_path` | `/usr/bin/journalctl` | Path of `journalctl`. Absolute. |
| `[sources.syslog]` | off | Syslog receiver over TCP, optionally TLS (6.7). |
| `[sources.docker]` | off | Docker containers through the reader (6.7). |
| `[sources.kubernetes]` | off | Pod logs from the node (6.7). |
| `[immediate] ttl_secs` | `3600` | Time to live of an immediate block that the daemon starts on its own. |
| `[immediate] limit` | `3` | Immediate blocks allowed per period. |
| `[immediate] period_secs` | `3600` | Period of the immediate-block limit. |

### 6.3 Enroll

Enrollment uses one token from the master (5.4). The zone must exist before the token can be created (5.1). Write the token into a file that only root can read, then enroll. As
root, the command runs the enrollment as the service user and installs the master key itself:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# open the file in an editor and paste the one line that starts with swbe1., then save
sudo swarmblock-client enroll -config /etc/swarmblock/client.toml -token-file /etc/swarmblock/enroll.token
echo "exit=$?"
sudo rm -f /etc/swarmblock/enroll.token
```

Expected output: `enrolled as client <client-id> in zone default; master key installed as /etc/swarmblock/master.pub;
waiting for approval by an administrator` and `exit=0`. Write down the `<client-id>`; you need it for the enforcer
(6.4) and for the approval (5.4).

Check the key file and the state:

```sh
sudo ls -l /etc/swarmblock/master.pub
sudo ls -ld /var/lib/swarmblock /var/lib/swarmblock/keys
```

Expected output: `master.pub` with mode `-rw-r--r--` and owner `root`. Both directories belong to `swarmblock`, mode
`drwx------`. **If `master.pub` has mode `600`, the enforcer cannot read it.** That happens when your shell has a
restrictive umask. Fix it with `sudo chmod 0644 /etc/swarmblock/master.pub`.

Until the client is approved, the daemon logs HTTP `401` from the master. That is expected (5.4).

If the token is refused, the token is used, expired, or from another master. Create a new token (5.4) and repeat this step.

Without root, enrollment runs as the current user. Then the master key must be installed by root with the command the tool
prints: `sudo install -m 0644 <path> /etc/swarmblock/master.pub`. Prefer the root variant.

### 6.4 Enforcer `enforcer.toml`

Create `/etc/swarmblock/enforcer.toml`. The enforcer checks that the file is owned by root or by its own user and is not
writable by group or others. The values are: the zone and the client ID from enrollment, the master's IP address (never
blocked), and the UID of the service user.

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
```

Replace the placeholders before you run the block:

- `<client-id>`: the ID from enrollment (6.3).
- `<master-ip>`: the IP address of the master, written as an IP literal. Hostnames are refused, because the enforcer has no
  DNS. This address is never blocked.
- `192.0.2.0/24`: your own networks (the same as in `client.toml`, or remove the line).

Check:

```sh
sudo grep -E '^(zone_id|client_id|peer_uid|dry_run)' /etc/swarmblock/enforcer.toml
```

Expected output: four lines with your values; `dry_run = true` and the numeric `peer_uid`.

Keys of `enforcer.toml` (from `internal/enforce/config.go`). Unknown keys are refused.

| Key | Default | Meaning |
|---|---|---|
| `zone_id` | none, required | Zone of the client. |
| `client_id` | none, required | Client ID from enrollment. |
| `master_public_key_file` | none, required | Pinned master key (owner root, `0644`). |
| `master_endpoints` | none, required | IP literals of the masters. They form the never-block set. |
| `allowlist` | empty | CIDR prefixes never blocked. |
| `backend` | `nftables` | `nftables` (default), `iptables` or `ufw` (experimental). |
| `dry_run` | `false` in the code; `true` in the example | Local dry run: the list is computed and logged, but no firewall rule is written. |
| `dry_run_max_secs` | not set | Optional limit of a dry run in seconds. |
| `dry_run_alarm_interval_secs` | `300` | How often the dry-run alarm is repeated. |
| `master_silence_secs` | `300` | Without a valid control frame for this long, the enforcer falls back to its fail-safe. |
| `tick_secs` | `5` | Work interval of the enforcer. |
| `protect_refresh_secs` | `60` | Refresh of the protected addresses. |
| `state_dir` | `/var/lib/swarmblock-enforcer` | Blocks and rollback protection: `blocklist-state.json` and `blocklist-state.json.entries`. |
| `[ipc] socket_path` | `/run/swarmblock/enforcer.sock` | Socket for the daemon. |
| `[ipc] peer_uid` | none, required | UID of the daemon's user (`id -u swarmblock`). Only this UID may use the socket. |
| `[ipc] max_frame_bytes` | list limit plus 1 MiB | Largest message on the socket. |
| `[limits] max_set_entries` | `100000` | Entries in the block set. |
| `[limits] max_parts` | `4096` | Partial prefixes produced by cutting a block. |
| `[limits] max_wide_blocks` | `16` | Admin-wide blocks the enforcer enforces. |
| `[immediate] max_ttl_secs` | `3600` | Longest time to live of an immediate block. |
| `[immediate] rate_limit`, `rate_period_secs` | `20`, `60` | Immediate blocks per period. |
| `[immediate] max_active` | `1000` | Immediate blocks active at once. |
| `[binaries]` | `/usr/sbin/nft`, `ipset`, `iptables`, `ip6tables`, `ufw` | Absolute paths of the tools. |

The enforcer's table in nftables is `inet swarmblock` with the sets `blocklist_v4` and `blocklist_v6`. Chapter 8 uses them.

### 6.5 Scenario package on the client

The daemon detects attacks only with a signed scenario package. The normal case is distributed by the master: as soon as you distribute the package with `swarmblockctl scenario set` (7.4), every client receives it through the stream and stores it in `/var/lib/swarmblock`. Until then the daemon runs without a package and waits. You copy nothing to the client.

Only for operation without master distribution do you set `scenario_package` in `client.toml` and place the package there (7.5). On a client with `scenario_package` the master distribution is switched off.

After the distribution (7.4), check the journal:

```sh
sudo journalctl -u swarmblock-client.service --no-pager | grep 'received scenarios' | tail -1
```

Expected output: one line `received scenarios count=8 version=<N>`, with the version from `swarmblockctl scenario show`.

### 6.6 Start the services

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer.service
sudo systemctl enable --now swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Expected output: two lines, `active` and `active`. If the daemon stops, read the journal:
`journalctl -u swarmblock-client.service -n 30 --no-pager`.

A waiting client logs HTTP `401` from the master until you approve it (5.4). That is expected. The enforcer's state
is shown by the status command. It needs the enforcer socket and runs as the service user:

```sh
sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml
```

Expected output: the state of the enforcer. Without a running enforcer the command prints `cannot reach the enforcer at
/run/swarmblock/enforcer.sock`.

Approve the client if you did not do it yet (5.4):

```sh
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

After approval the daemon receives the block list. With `dry_run = true`, the enforcer writes no rule. Continue with
chapter 8 to test the path, and with chapter 9.2 for the alarms.

### 6.7 Log sources

Every source names what it reads. The scenario names the source with the same ID (`file:<path>`, `journald:<unit>`,
`syslog:<program>`, `docker:<name>`, `k8s:<name>`). A scenario only sees the lines of a source that appears in its
`sources` list. Choose the sources that match the scenarios in your package.

The daemon reads a log file from its end. Lines written before the daemon started are not evaluated; lines written
after the start are read.

**Files.** Absolute paths. The service user must be able to read the
file: the unit has the supplementary groups `systemd-journal` and `adm`, which allow reading `/var/log/auth.log` on Debian
and Ubuntu.

```toml
[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]
```

**journald.** systemd units. The daemon reads through `journalctl` (`journalctl_path`). Lines that `logger` writes belong to no unit and do not appear here; for tests use real log lines or the `syslog` source.

```toml
[sources]
journald_units = ["ssh.service", "postfix.service"]
```

**Syslog.** A TCP receiver for remote hosts, optionally with TLS. `allowed_senders` must not be empty. Set both the
certificate and key, or neither. `tls_client_ca_file` requires TLS. `tls_pq_only = true` refuses classical TLS
connections.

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

**Docker.** Requires the group `docker` on the host and the unit `swarmblock-docker-reader.service`. Enable it after the
client configuration is complete:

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

Each container entry names one container exactly (`name`) or selects containers by `label = "key=value"`. A label entry
needs a `source_name`. The scenario source is `docker:<source_name>`. Enable the reader:

```sh
sudo systemctl enable --now swarmblock-docker-reader.service
systemctl is-active swarmblock-docker-reader.service
```

Expected output: `active`. The reader fails with status `216/GROUP` when Docker is not installed.

**Kubernetes.** Reads the pod log files of the node (the CRI log directory). Selectors name a namespace, a pod (a prefix
ends with `*`) and a container.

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

The scenario source is `k8s:<source_name>`. The daemon needs read access to `/var/log/pods`. Check the path on your node
before you use this source; the tests cover the parser, not a live cluster.

After any change of `client.toml`, restart the daemon: `sudo systemctl restart swarmblock-client.service`, then check with
`systemctl is-active swarmblock-client.service`.

---

## 7. Scenarios

A scenario describes one kind of attack: which log lines show it, which address they name, and how often it must happen.
Clients detect with the scenarios. The master scores the detections with the weights of the zone policy (5.2). The two
must use the same names.

The standard scenarios are in `scenarios/default.toml` in the repository. Scenarios are delivered as a **signed package**:
the master signs the source with its signing key, and each client checks the signature before it uses the package.
Unsigned or altered packages are refused.

### 7.1 Sign and verify a package (on the master host)

The signing command reads the master configuration (for the key) and runs as the master's user `swarmblock-master`. The source file must be
owned by root or by the service user, because the tool reads it with the same rule as the other files of the master. Copy
the standard source to a root-owned place first:

```sh
cd <repository-path>
sudo install -m 0644 scenarios/default.toml /etc/swarmblock/scenarios.toml
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario sign \
  -config /etc/swarmblock/master.toml -in /etc/swarmblock/scenarios.toml -out /var/lib/swarmblock-master/scenarios.pkg
echo "exit=$?"
sudo -u swarmblock-master /usr/bin/swarmblock-master scenario verify \
  -config /etc/swarmblock/master.toml -in /var/lib/swarmblock-master/scenarios.pkg
echo "exit=$?"
```

Expected output: `exit=0` after the signing and `ok: version <number>, 8 scenarios` followed by `exit=0`. The version is the
Unix time of the signing, so every new signing is newer than the last. `scenario sign` takes `-version N` only if you need a
fixed number; N must be higher than the version in the output file, if that file exists.

The signed file is public. Its mode is `0644`. It contains no secret.

Hosts that run the scenario tool with the `sign` subcommand need the master configuration and the passphrase, as the
signing key is in the keystore. A client host never signs.

### 7.2 Scenario names and weights of the default policy

The default policy knows all names of the standard package. A signal with a scenario name that the policy does not know is refused (reason `unknown`). Weight and half-life are shown by `swarmblockctl zone policy get default`:

| Scenario | Weight | Half-life | Block scope |
|---|---|---|---|
| `ssh-failed-password` | 1 | 3600 s | `single` |
| `ssh-invalid-user` | 1 | 3600 s | `single` |
| `ssh-preauth-scan` | 1 | 3600 s | `single` |
| `http-auth-failure` | 1 | 3600 s | `single` |
| `http-auth-flood` | 1 | 3600 s | `single` |
| `http-scanner` | 1 | 3600 s | `single` |
| `postfix-sasl-failure` | 1 | 3600 s | `single` |
| `dovecot-auth-failure` | 1 | 3600 s | `single` |

The policy also contains `http-exploit` (weight 2, half-life 7200 s, scope `slash64`) and `ssh-bruteforce` (weight 1, half-life 3600 s, scope `single`). Chapter 8 uses these two names for its test scenarios.

### 7.3 Write your own scenario

Create a source file with `[[scenario]]` tables. Only the tables are allowed in the source. `version` and `issued_at` are
set by the signing command, and a source that contains them is refused. The fields (from `internal/scenario/scenario.go`):

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | `[a-z0-9-]`, unique in the package. **It must be a scenario of the zone policy** (7.2). |
| `description` | yes | short text, up to 256 characters |
| `sources` | yes | the sources the scenario reads, for example `file:/var/log/auth.log`, `journald:sshd`, `syslog:<program>`, `docker:<name>`, `k8s:<name>` |
| `patterns` | yes | regular expressions, each anchored with `^` and `$`; the address is in the named group `ip` |
| `ip_field_trust` | yes | `structured` (the address is in a fixed column) or `free_text` |
| `requires_tcp_handshake` | yes | `true` for services that log only after a TCP handshake |
| `protocol` | yes | short name of the protocol, `[a-z0-9-]` |
| `threshold` | yes | number of events that count as one detection, 1 to 10000 |
| `window_secs` | yes | time window for the threshold, 1 to 86400 |
| `severity` | yes | 0 to 10 |
| `transport` | no | `tcp` (default); `udp` is refused |
| `xff`, `distinct_users`, `distinct_paths`, `unambiguous`, `ipv6_scope` | no | see `scenarios/README.md` |

Patterns use the `ip` group only for the address. The reference is `scenarios/README.md`.

### 7.4 Put the package on the clients

The master distributes the package to all clients: `swarmblockctl scenario set` takes a TOML source (7.3), the master signs it with a new version (the Unix time) and sends it to the clients through the stream. The command asks for confirmation; `--yes` skips the question. The tool refuses a file that belongs to a user other than the one who runs it.

```sh
cd <repository-path>
swarmblockctl scenario set scenarios/default.toml --yes
swarmblockctl scenario show
```

Expected output: `scenario package version <N> set: 8 scenarios`, then `version: <N>`, `issued:` and the line `scenarios:` with the eight names from 7.2.

A client without `scenario_package` in `client.toml` (6.2) takes the package and stores it. Check it on the client (6.5).

### 7.5 Own local package

A local package is only needed when a client is to work without master distribution. The steps: source file (7.3), signing (7.1), copy to the client (mode 0644 to `/etc/swarmblock/scenarios.pkg`) and `scenario_package = "/etc/swarmblock/scenarios.pkg"` in `client.toml`.

As long as `scenario_package` is set, the client ignores the packages of the master. To go back, remove the line and restart the client. It then takes the package of the master if that is newer than the local one, because a client never goes back to an older package. If it is older, run `scenario set` again: every upload gets the current time as version.

---

## 8. Test attack

This chapter tests the whole path on one client: a log line, the detection, the signal, the score, the decision and the
rule in nftables. It uses only a log file that you write to yourself. Nothing attacks anything.

There are two tests. Test A is an **immediate local block**: the client blocks on its own, and the master's policy plays no
part. Test B is a **score block**: the master decides, which needs the test policy of 8.3. Do test A first; it is the
smallest check of the enforcer path. The smoke test in `scripts/smoke-inside.sh` does the same as test A.

**The test address.** Use a public IPv4 address that you control or that nobody needs, and that is **not** in the built-in
never-block set. Private, loopback, link-local, CGNAT, multicast, reserved and documentation ranges (for example
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are never blocked. The list is in `internal/netset/netset.go`
(ADR-0016). In the commands below, `<test-ip>` is that address.

**Order matters.** The daemon reads a log file from its end. Lines that were written before the daemon started are not
evaluated. Always start the daemon first, then write the attack lines.

### 8.1 Distribute the test scenario (on the workstation)

The test scenario is named `ssh-bruteforce`, which the default policy knows (7.2). Its source has one pattern: a line `FAILED login from <address>` in the test log file. Create the source on the workstation:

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

Expected output: `scenario package version <N> set: 1 scenarios` and `scenarios: ssh-bruteforce`. The test package replaces the eight standard scenarios on all clients. Restore the standard package after the test (8.9).

### 8.2 Test log file and source (on the client host)

```sh
sudo touch /var/log/swarmblock-test.log
sudo chmod 0644 /var/log/swarmblock-test.log
```

Add the file to `[sources]` in `/etc/swarmblock/client.toml`. The journald line from 6.2 may stay:

```toml
[sources]
journald_units = ["ssh.service"]
files = ["/var/log/swarmblock-test.log"]
```

Start the services in this order, and check them:

```sh
sudo systemctl restart swarmblock-enforcer.service
sudo systemctl restart swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Expected output: `active` twice. The daemon logs `master reachable` when it is connected and approved (the approval comes
in 8.4). Until the approval the daemon logs HTTP `401` from the master; that is expected.

### 8.3 Test policy (on the master host)

The standard policy needs a trusted client and five minutes of observations, and it never blocks a single client. The test
policy changes four values. Each change is needed for test B; the same values are used by the master's end-to-end test
`internal/e2e/detection_test.go`.

| Key | Standard | Test | Why |
|---|---|---|---|
| `allow_single_client` | `false` | `true` | one client may block |
| `per_client_cap` | `2` | `4` | one client reaches `0.9 × 4 = 3.6`, which is at least `t_local` (3) |
| `trust.initial_trust` | `0.1` | `0.9` | a new client counts fully |
| `min_span_secs` | `300` | `0` | no five-minute span is needed |

Save the standard policy first, so that you can put it back (8.9). Then make the test policy:

```sh
swarmblockctl zone policy get default > policy-standard.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' \
    -e 's/"initial_trust": 0.1,/"initial_trust": 0.9,/' \
    -e 's/"min_span_secs": 300,/"min_span_secs": 0,/' policy-standard.json > policy-test.json
swarmblockctl zone policy set default policy-test.json --yes
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap|min_span_secs)"'
```

Expected output: `policy of zone 'default' set`, then the three lines with `true`, `4` and `0`. If `zone policy set`
answers with `invalid policy`, read the message: it names the check that failed.

The approval in 8.4 gives the client trust 0.9 as well, so the test does not depend on `initial_trust`.

### 8.4 Approve the client (on the master host)

The zone and the client exist from chapters 5 and 6. The client is pending until now. Approve it with trust 0.9:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: `client '<client-id>' approved (blocks: cut 0, lifted 0, kept 0, failed 0)`.

### 8.5 Test A: immediate local block (no policy change)

The client blocks by itself when a scenario is `unambiguous`, its address field is structured, and the source is a local,
permission-checked file. The smoke test uses this path with the name `http-exploit`, which the default policy knows. Run it
with the policy of 5.2 (or the test policy: it does not matter here). Add the scenario to the test package instead of
the one of 8.1 by writing this source and signing it as in 8.1:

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

Distribute the package with `swarmblockctl scenario set` (8.1) and set `dry_run = false` first (8.6). Then write one line. Afterwards, distribute the package of 8.1 again for test B:

```sh
echo "Exploit <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null
sleep 20
sudo nft list set inet swarmblock blocklist_v4
```

Expected output: the set with the element `<test-ip>`. This needs `dry_run = false` in `enforcer.toml` (8.6). With dry run on,
the list has the address, but no rule is written. Test A is the check that the enforcer really writes a rule.

### 8.6 Enforcer in dry run, then not

The enforcer writes rules only when `dry_run` is `false`. Keep `dry_run = true` for the first look at the decisions (test B).
For test A and for the final check, set it to `false`:

```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Check the table after the restart and the next line:

```sh
sudo nft list ruleset | grep -n "blocklist_v4"
```

Expected output: at least one line with `blocklist_v4` in the `swarmblock` table. If the set is empty, check the alarms (9.2)
and the enforcer's log: `journalctl -u swarmblock-enforcer.service -n 30 --no-pager`.

### 8.7 Test B: score block

Use the test policy (8.3) and the approved client (8.4). The score block needs the events of two bursts in two different
five-minute buckets, because one client counts at most 3 events per bucket and address (5.2). Send the first burst, wait
more than five minutes, and send the second burst:

```sh
for i in 1 2 3; do echo "FAILED login from <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null; done
sleep 330
for i in 1 2 3; do echo "FAILED login from <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null; done
sleep 20
```

Expected output: no output from the loop. Check the six lines: `sudo tail -n 6 /var/log/swarmblock-test.log`.

Then check the decision on the master:

```sh
swarmblockctl decision list --zone default
```

Expected output: one row with the target `<test-ip>`, the action `block`, the source `local`, and a score of at least 3.
If there is no row, read the messages of chapter 12 in this order: the lines are in the file, the daemon is connected
(`master reachable`), the policy is the test policy (`zone policy get`), the client is approved with trust 0.9
(`client list`), and the scenario package has `ssh-bruteforce`.

The decision is also on the client's list. With `dry_run = false` (8.6), the rule appears in `nft list set inet swarmblock blocklist_v4`.

### 8.8 Result

- Test A passed when `<test-ip>` is in `blocklist_v4` after one line.
- Test B passed when `decision list` shows the block and, with `dry_run = false`, the rule is in nftables.

Both tests use `<test-ip>` only; the decisions expire after the TTL (one hour at first).

### 8.9 Clean up

Remove the test block, restore the policy and the packages, and remove the test source. Each step is one command:

```sh
swarmblockctl decision list --zone default
swarmblockctl decision remove <decision-id> --zone default --yes
swarmblockctl zone policy set default policy-standard.json --yes
```

Use the decision ID of the first column. `policy-standard.json` is the file you saved in 8.3.

On the client: set `dry_run = true` again if you do not want blocks yet, remove the line `files = ["/var/log/swarmblock-test.log"]`
from `[sources]` in `client.toml`, install the standard package again (7.4), and delete the test files:

```sh
sudo sed -i 's/^dry_run = false/dry_run = true/' /etc/swarmblock/enforcer.toml
sudo rm -f /var/log/swarmblock-test.log
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

On the master host, delete the test package and its source: `sudo rm -f /var/lib/swarmblock-master/test-scenarios.pkg /etc/swarmblock/test-scenario.toml`.

---

## 9. Operation

### 9.1 Status

| Question | Command | Where |
|---|---|---|
| Which clients exist, their state, trust, address, alarm | `swarmblockctl client list --zone default` | master |
| One client with the latest enforcer report | `swarmblockctl client show <client-id> --zone default` | master |
| Counts and rates of a zone | `swarmblockctl stats --zone default` | master |
| Active blocks | `swarmblockctl decision list --zone default` | master |
| Enforcer state of a client | `sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml` | client |
| Services | `systemctl is-active swarmblock-client.service swarmblock-enforcer.service` | client |

`client list` shows `STATUS` (`pending`, `approved`, `suspended`), `TRUST`, `DRY-RUN`, `LAST-SEEN`, `ADDR`, `ALARM` (the open
alarm of the client) and `COVERING` (the number of blocks that cover it).

### 9.2 Alarms

The master raises an alarm when something needs an operator. Each alarm is stored in the audit log with the action
`alarm.<name>`. Read them with `swarmblockctl audit --limit 50`. The table lists every alarm name the code raises, with the
first action to take.

| Alarm | Meaning | First action |
|---|---|---|
| `enforcer_unreachable` | the enforcer of a client does not answer the daemon | check `swarmblock-enforcer.service` and the socket `/run/swarmblock/enforcer.sock` on the client |
| `enforcer_report_invalid` | reports of the enforcer are dropped, because they do not verify | check that `/etc/swarmblock/master.pub` belongs to this master (re-enroll if not), and the clocks |
| `enforcer_awaiting_control` | the enforcer has not received its first control frame | check the daemon's connection to the master (`journalctl -u swarmblock-client.service`) |
| `enforcer_list_expired` | the enforcer has no valid block list | the daemon does not receive lists: check the connection, the network, the clock |
| `dry_run_unrequested` | the enforcer is in dry run, but the master did not ask for it | set `dry_run = false` in `enforcer.toml` and restart the enforcer, or confirm the dry run in the zone (9.3) |
| `enforcer_rejected` | the enforcer rejected entries of a list | check the limits (`[limits]`) and the backend; read the enforcer log |
| `enforcer_sync_errors` | the enforcer had errors while it wrote the rules | read `journalctl -u swarmblock-enforcer.service`; usually a missing nft tool or a kernel error |
| `scenario_version_stale` | the client runs another scenario version than the master | copy the current package to the client (7.4) and restart the daemon |
| `signal_own_client` | signals name addresses of your own active clients | a client sees an attack from a client address; check `allowlist` and NAT (6.2, 9.4) |
| `snapshot_truncated` | the list exceeds the limits; the lowest-scoring blocks are left out | reduce the blocks (expire or remove decisions) or raise `max_set_entries` on the enforcer |
| `allowlist_over_cap` | the allowlist exceeds the wire limit and is cut | shorten the allowlist; combine networks |
| `client_address_changed` | a client comes from another address; its blocks are kept until an operator confirms | confirm the new address: `client protect-address <id> --zone default --address <ip>` |
| `peer_address_changed` | the host name of a peer resolves to new addresses; they protect new blocks only | check with the peer; to confirm, set the endpoint again: `peer update <id> --endpoint <host:port>` |
| `peer_addresses_too_many` | the host name of a peer resolves to more than 16 addresses; the answer is ignored | check the name with the peer or use a literal address |
| `admin_wide_block_kept` | an admin-wide block cannot be cut to the allowlists and is kept | review the block: `decision list`, then remove it or narrow it |
| `adjustment_failed` | a daily job could not adjust the blocks | read the audit log for the failing target |
| `known_service_pending` | a known-service list changed and waits for confirmation | review and confirm (9.4) |
| `known_service_refused` | a known-service list was refused | check the URL and the content of the vendor list; fix the source |
| `known_service_failed` | a known-service list could not be downloaded | check the URL, DNS and TLS from the master host |

### 9.3 Dry run

Dry run computes everything but writes no rule. Use it during the introduction phase. There are four switches, from the
broadest to the narrowest:

| Switch | Command or key | Effect |
|---|---|---|
| Master | `swarmblockctl master dry-run on --until 24h` (admin) | the master tells all enforcers to run in dry run |
| Zone | `swarmblockctl zone dry-run default on --until 24h` (admin) | all clients of the zone |
| Client | `swarmblockctl client dry-run <client-id> on --zone default` (admin) | one client |
| Enforcer | `dry_run = true` in `enforcer.toml` | local; the enforcer keeps the list, but writes no rule |

`--until` applies only to `on`. Without it, the switch stays on until you switch it off. Check the state with
`swarmblockctl zone list` (column `DRY-RUN`) and `swarmblockctl client list --zone default` (column `DRY-RUN`). The alarm
`dry_run_unrequested` (9.2) tells you when a client runs in dry run that the master did not request.

### 9.4 Allowlists and known services

An allowlist entry is never blocked by detection. It is one network in CIDR notation per line (a single address as `/32` or `/128`); `#` starts a comment. An address without a prefix is refused by the master (422).

```sh
cat > allow-zone.txt <<'TXT'
# monitoring host
<network>   # the network to keep, for example 192.0.2.0/24
TXT
swarmblockctl allowlist set allow-zone.txt --zone default --reason "monitoring network"
swarmblockctl allowlist get --zone default
```

Expected output of the first command: `allowlist of zone default set: 1 entries` and possibly the blocks that were adjusted.
The global allowlist (for every zone) uses the same commands without `--zone` and needs the admin role. `-` reads from
stdin.

Known services are networks of a vendor (for example a search engine). They come from the `[[known_services]]` keys (3.3). The
master downloads the lists over HTTPS. A new or changed list waits as `known_service_pending` until an admin confirms it:

```sh
swarmblockctl known-service list
swarmblockctl known-service confirm <name> --hash <hash>
```

The `<hash>` is the fingerprint that `known-service list --json` shows for the pending state. The confirmation takes the
state you reviewed; a different state is refused.

### 9.5 Address changes and protect

A client that comes from another address raises `client_address_changed`. Its blocks stay in force until you confirm the
new address. Confirm it with the address you checked:

```sh
swarmblockctl client protect-address <client-id> --zone default --address <new-address>
```

`--address` must be the address the client has now. Another address is refused. Use `client show` to see both addresses.

### 9.6 Suspend and unsuspend a client

Suspending pauses a client; its status becomes `suspended`.

```sh
swarmblockctl client suspend <client-id> --zone default
swarmblockctl client unsuspend <client-id> --zone default
```

`unsuspend` does not approve the client again: it returns to `pending`. Approve it again (5.4). To remove a client for
good, use `swarmblockctl client remove <client-id> --zone default --yes`.

### 9.7 Manual decisions

Block or allow an address by hand. The `--reason` text goes to the audit log. A broad block (a network, not one address)
needs a reason and is limited by `max_wide_blocks` and `max_admin_wide_ttl`.

```sh
swarmblockctl decision block <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision allow <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision remove <decision-id> --zone default --yes
```

### 9.8 Metrics

`metrics_listen` serves Prometheus text on `GET /metrics`, plain HTTP, on loopback by default. Outside loopback, set
`metrics_token_file` (mode `0600` or stricter) and send the token as `Authorization: Bearer <token>`. Example of a scrape
configuration on a monitoring host:

```yaml
scrape_configs:
  - job_name: swarmblock-master
    metrics_path: /metrics
    authorization:
      credentials_file: /etc/prometheus/swarmblock-metrics.token
    static_configs:
      - targets: ["master.example.org:9464"]
```

The metric names start with `swarmblock_`, for example `swarmblock_enforcer_alarms_total` (counter by alarm name, appears after the first alarm).

### 9.9 Backup and restore

The master has no backup command in this version. A consistent backup needs the database and the keys together with the
passphrase. Stop the master, copy the data directory and the passphrase file, and start it again:

```sh
sudo systemctl stop swarmblock-master.service
sudo tar -C / -czf /root/swarmblock-master-backup.tar.gz var/lib/swarmblock-master etc/swarmblock/passphrase
sudo systemctl start swarmblock-master.service
sudo chmod 0600 /root/swarmblock-master-backup.tar.gz
```

Move the archive off the host, encrypted. **The passphrase is in the archive, so the archive must be as secret as the
keys.** Keep one copy of the passphrase in your password manager as well; an archive without the passphrase is useless.

Restore on a fresh host with the same version: install the packages (2.1), extract the archive to `/`, check the owners
(mode `0700` for `/var/lib/swarmblock-master`, owner `swarmblock-master`), install the unit (3.2.4), and start the master.

For a client, the state is `/var/lib/swarmblock` (keys and `state.db`) and `/etc/swarmblock`. Restore them the same way. A
client that loses its state enrolls again.

### 9.10 Updates

Update the packages on a client. Running services are restarted by the package scripts:

```sh
sudo apt-get update && sudo apt-get install --only-upgrade swarmblock-client      # Debian, Ubuntu
sudo dnf upgrade swarmblock-client                                                   # Rocky, Alma, RHEL
```

Without a repository (packages from 2.4) install the new version with `sudo dpkg -i <file>.deb` or `sudo dnf install ./<file>.rpm`; configuration and keys stay.

Update the master: stop the service, replace the binary, start it. The store migrations run when the master starts, and an
applied migration must not change between versions. Back up first (9.9).

```sh
sudo systemctl stop swarmblock-master.service
sudo install -m 0755 <new-binary> /usr/bin/swarmblock-master
sudo systemctl start swarmblock-master.service
systemctl is-active swarmblock-master.service
```

Docker: `docker compose pull && docker compose up -d master` in your Compose directory (3.1.1). Replace `<new-binary>` with the file
from `make build` (2.3) or the packages. Check the version after an update in the log: the start line `master running` must
appear.

### 9.11 Keys and certificates

| Item | Lifetime | Renewal |
|---|---|---|
| Master CA | 10 years | none; a new CA means every client enrolls again |
| Master server certificate for clients and enrollment | 1 year | automatic, when a third of the lifetime is left |
| Client and bouncer certificates | `cert_validity`, default 7 days | automatic; the client renews when `renew_remaining_fraction` (default one third) of the lifetime is left |
| Signed block lists | `list_validity`, default 1 hour | renewed continuously by the master |
| Admin certificate (HTTPS) | your choice | you; set `admin_cert_file` and `admin_key_file` again |
| Keystore passphrase | does not expire | no command to change it in this version |

The master renews its server certificate by itself. For the client certificate, the enforcer status (9.1) shows the
state of the connection.

### 9.12 Uninstall

Remove a client. Stop the services, remove the package, and keep the state if you may come back:

```sh
sudo systemctl disable --now swarmblock-client.service swarmblock-enforcer.service
sudo systemctl disable --now swarmblock-docker-reader.service 2>/dev/null || true
sudo apt-get remove swarmblock-client        # Debian, Ubuntu
sudo dnf remove swarmblock-client            # Rocky, Alma, RHEL
```

The package keeps `/etc/swarmblock`, `/var/lib/swarmblock*` and the users, because they hold the keys. Remove them only when the
host will never be a client again. **This deletes the keys.** Ask the master's
admin to remove the client (`client remove`) first.

```sh
sudo rm -rf /etc/swarmblock /var/lib/swarmblock /var/lib/swarmblock-enforcer /var/lib/swarmblock-bouncer
```

The nftables table `inet swarmblock` stays with its blocks after the package is removed. Check it with `sudo nft list table inet swarmblock`.
Delete it only when you want all blocks gone at once: `sudo nft delete table inet swarmblock`.

Remove the master: stop and disable `swarmblock-master.service`, remove `/etc/systemd/system/swarmblock-master.service` and
`/usr/bin/swarmblock-master`, and remove `/var/lib/swarmblock-master` only when you have a verified backup (9.9) and no clients are
left to protect.

---

## 10. Bouncer

The remote bouncer takes the master's block list and applies it outside the client hosts: to a Cloudflare list, to AWS WAF IP
sets, to an OPNsense alias, to reverse proxies that pull the list over HTTPS, and to bouncer agents on FreeBSD (pf) and
Windows (Windows firewall). It is a separate binary, `swarmblock-bouncer`. It enrolls with the master like a client, with a
token of kind `bouncer`.

The bouncer has no package in this version. Build the binary in the Go container and install it:

```sh
cd <repository-path>
docker run --rm -v "$PWD":/work -w /work -e CGO_ENABLED=0 golang:1.27.5-trixie \
  go build -trimpath -ldflags="-s -w" -o dist/bin/ ./cmd/swarmblock-bouncer
sudo install -m 0755 dist/bin/swarmblock-bouncer /usr/bin/swarmblock-bouncer
/usr/bin/swarmblock-bouncer; echo "exit=$?"
```

Expected output: the line `swarmblock-bouncer: usage: swarmblock-bouncer <command> [flags]` and then `exit=1`.

The users `swarmblock-bouncer` and the state directory `/var/lib/swarmblock-bouncer` come from the sysusers and tmpfiles
files of 3.2.1 (or 2.1 on a client host). The bouncer's examples are in `packaging/examples/bouncer.toml` and
`packaging/examples/bouncer-agent.toml`.

### 10.1 Enroll the bouncer

On the master, create a token of kind `bouncer` (5.4). Then on the bouncer host, write the token to a root-only file and
enroll as the service user:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# paste the swbe1. line into the file, then:
sudo -u swarmblock-bouncer /usr/bin/swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
```

Expected output: a line that names the zone (the exact text is not verified yet). An administrator approves the bouncer in the same way as a client
(5.4). The approval is `swarmblockctl client approve <bouncer-id> --zone default`. Without `--trust`, the bouncer gets no trust
value; bouncers take no trust (the API refuses `--trust` for a bouncer).

The enrollment is not tested in this guide. The bouncer enrolls as the service user, which cannot install the master key file
for you. If the enroll output asks you to install `master.pub`, do it as root with `install -m 0644`.

### 10.2 `bouncer.toml`

Keys and defaults are from `internal/bouncer/config.go`. The example in `packaging/examples/bouncer.toml` shows all targets.
Minimal file for one target:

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

Replace the placeholders. `never_block` lists your own addresses that the bouncer never blocks (admin networks, egress
addresses); the built-in never-block set of 5.2 always applies. Start with `dry_run = true`; the bouncer then makes no
new blocks, and removals continue.

| Key | Default | Meaning |
|---|---|---|
| `state_dir` | none, required | State and rollback protection of the bouncer. |
| `dry_run` | `false` | No new blocks; removals continue. |
| `allowlist` | empty | CIDR prefixes never blocked. |
| `never_block` | empty | Addresses never blocked (admin networks, egress). |
| `sync_interval_secs` | `30` | Interval of the sync with the targets. |
| `max_parts` | `1000` | Partial prefixes from cutting, in total. |
| `max_wide_blocks` | `4` | Admin-wide blocks the bouncer enforces. |
| `[master] url`, `addr` | none, required | As for the client (6.2). |
| `[master] heartbeat_interval_secs` | `15` | Heartbeat to the master. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | Backoff. |
| `[master] renew_remaining_fraction` | `0.3333` | Certificate renewal point. |
| `[[targets]]` | none | One block per target; see 10.3. |
| `[pull]` | off | Pull endpoint for reverse proxies (10.4). |
| `[agent_pull]` | off | Endpoint for bouncer agents (10.5). |
| `[metrics] listen` | off | Metrics of the bouncer (loopback, plain HTTP in the example: `127.0.0.1:9199`). |

### 10.3 Targets

Each `[[targets]]` table writes the list to one external system. `name` must be unique.

**Cloudflare** (`type = "cloudflare"`): the account ID, the list ID and an API token file (mode 0600). Keys: `account_id`,
`list_id`, `api_token_file`, `max_entries` (default 10000), `endpoint`, `ca_file`.

**AWS WAF** (`type = "aws_waf"`): region, scope, the IPv4 and IPv6 IP sets, and a credentials file (mode 0600). Keys:
`region`, `scope`, `ipset_v4 = { name = "...", id = "..." }`, `ipset_v6 = { ... }`, `credentials_file`, `take_ownership`,
`max_entries` (default 10000). The IP sets are replaced as a whole. If they hold entries this bouncer did not write, the
target stops until you confirm with `take_ownership = true`.

**OPNsense** (`type = "opnsense"`): base URL, the alias name and a credentials file. Keys: `base_url`, `alias`,
`api_credentials_file`, `ca_file`, `max_entries` (default 50000).

These targets call external services. They are not tested in this guide, because the external services are not part of the
test environment. Test with `dry_run = true` first, and check the target's list in its own console.

### 10.4 Pull endpoint for reverse proxies

The `[pull]` table serves the list over HTTPS to consumers that pull it, for example nginx, Traefik or curl. Each consumer
has a bearer token. The endpoints are `GET /v1/blocklist.txt` (plain text list), `GET /v1/snapshot` and `GET /v1/deltas`.

```toml
[pull]
listen = "0.0.0.0:8443"
cert_file = "/etc/swarmblock/pull.crt.pem"
key_file = "/etc/swarmblock/pull.key.pem"
allowed_networks = ["10.0.0.0/8"]
rate_limit_per_min = 60
max_connections_per_ip = 16
```

The certificate is an ordinary PEM certificate, because consumers cannot check the post-quantum certificates of the internal
CA. The key exchange is X25519MLKEM768 only, so a consumer must support it. Test with a current `curl` on a host that
is in `allowed_networks`.

Manage the tokens on the bouncer host:

```sh
swarmblock-bouncer pull-token create --config /etc/swarmblock/bouncer.toml --name proxy-1 --networks 10.0.0.0/8 --ttl 720h
swarmblock-bouncer pull-token list --config /etc/swarmblock/bouncer.toml
swarmblock-bouncer pull-token revoke --config /etc/swarmblock/bouncer.toml <token-id>
```

The `create` command prints the token once. Expected output of `list`: the names and the expiry, without the secret. The
consumer sends `Authorization: Bearer <token>`. Without a valid token the endpoint answers with `401` and the header
`WWW-Authenticate: Bearer realm="swarmblock"`.

### 10.5 Bouncer agents (FreeBSD and Windows)

An agent is a small process on the host that applies the list with the host's own firewall. The bouncer serves agents at
`[agent_pull]`: `listen` (mutual TLS, snapshot, deltas and renewal), `enroll_listen` (TLS without client certificate,
enrollment only), a CA passphrase file (at least 16 characters), `server_names`, `endpoint` (written into the tokens) and the
allowed networks.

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

Create a one-time token for each agent on the bouncer host, valid for one hour by default:

```sh
swarmblock-bouncer agent-token --config /etc/swarmblock/bouncer.toml --name web-1 --ttl 1h
```

On the agent host, with its own configuration file (`packaging/examples/bouncer-agent.toml`), the agent has three commands:

```sh
swarmblock-bouncer agent enroll --config /usr/local/etc/swarmblock/agent.toml --token-file <token-file>
swarmblock-bouncer agent fetch --config /usr/local/etc/swarmblock/agent.toml
swarmblock-bouncer agent apply --config /usr/local/etc/swarmblock/agent.toml
```

`fetch` gets the list from the bouncer and checks the master signature with `master_public_key_file`. `apply` writes the rules
with the backend. The two processes run separately (the unit files `swarmblock-bouncer-agent-fetch.service` and
`swarmblock-bouncer-agent-apply.service` for Linux hosts). Backends in the example:

- `type = "pf"` on FreeBSD: a pf table (`table = "swarmblock"`) with the path of `pfctl`.
- `type = "windows_firewall"` on Windows: the PowerShell path and the directions (`directions = ["inbound"]`). The example
  notes that privilege separation is not available on Windows yet: the apply process runs with the rights the host gives it.

The agent's config values are in `internal/bouncer/agent/config.go`. A FreeBSD service script is not part of the repository.
The agent and its backends are tested in the repository's tests, not on the hosts. Check the table after the first apply
(for pf: `pfctl -t swarmblock -T show`; for Windows: list the firewall rules the agent manages).

---

## 11. Peers, community master, access master

This chapter connects masters to each other. A peer is another master that exchanges block decisions with yours over
mutual TLS. A community master creates a block only when several independent operators report the same target. An
access master serves small masters, which have no operator of their own and join a community through it. Chapters 1
to 10 come first: this chapter uses the admin API, `swarmblockctl` and a zone.

- 11.1 connects two peers (a),
- 11.2 sets up a community master with sub-masters and canaries (b),
- 11.3 sets up an access master with its portal (c), with the OIDC sign-in in 11.4 and the lifting of bans in 11.5,
- 11.6 joins a small master to a community through an access master (d).

Every master of this chapter has its own CA and keys. Do not copy `data_dir` or the key store from one master to
another.

### 11.1 Two peers

Both masters (A and B) need a unique `master_id`, an `operator_id` and, if peers must reach them, a peer listener.
The peer port (default `7445`) must be reachable from the other master. Example for master A (B is configured the
same way with its own values):

```toml
operator_id = "operator-a"
server_names = ["master-a.example.org"]
enroll_public_endpoint = "master-a.example.org:7444"
peer_listen = "0.0.0.0:7445"
peer_endpoint = "master-a.example.org:7445"
```

- `peer_listen`: address of the mutual TLS listener of the federation. Empty: the master does not listen for peers.
- `peer_endpoint`: `host:port` under which peers reach this listener. It goes into the peer offer. Empty: peers must
  dial this master.
- `operator_id`: the operator of this master. Masters with the same operator count as one vote (see the notes).
- `server_names`: the first entry is the TLS server name in the peer offer, so the other side checks the certificate
  against it.

Add the keys of this example to the `master.toml` of chapter 3 and keep its `master_id` and `data_dir`. A key that already
exists is changed, not added a second time, because TOML refuses duplicate keys.

Restart the master after the change: `sudo systemctl restart swarmblock-master.service`.

1. **Export the offer on each side.** The offer is public. Run the command as the master user, as in chapter 3:
   ```sh
   sudo -u swarmblock-master /usr/bin/swarmblock-master peer export --config /etc/swarmblock/master.toml --out /tmp/offer-a.json
   ```
   The file holds a signed JSON envelope. Give it to the operator of the other master (for example by a file
   transfer), then remove the copy from `/tmp`.

2. **Import on the other side and compare the fingerprints out of band.** `peer add` first shows the CA fingerprint
   and the master key ID of the offer and asks for `yes`. Compare both values by phone, Signal or in person with the
   operator of the offering master. This comparison is the only authenticity check of the peering.
   ```sh
   swarmblockctl peer add offer-a.json \
     --role peer \
     --send-enabled true --receive-mode observe \
     --operator-id operator-a \
     --accept-policy accept.json --forward-policy forward.json
   ```
   Expected output: the preview lines `ca fingerprint: ...` and `master key id: ...`, then the question
   `Type yes to import:`. Type `yes` only if both values match. A script can pass `--fingerprint <ca>:<key-id>`
   instead; the command then refuses an offer whose values differ.

   The import defaults are restrictive: role `peer`, trust level `observer` with trust score `0`, receive mode `none`,
   sending off. The options above open the peer step by step. `--trust-level` takes `untrusted`, `observer`,
   `trusted` or `core`; `--trust-score` takes a number. `--disabled` imports the peer without activating it.

   `accept.json` says which decisions of the peer are adopted. Anything that is not allowed is refused: without
   `scenarios` no decision is adopted, and without `target_zones` nothing flows in.
   ```json
   {
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400,
     "min_score": 0,
     "min_trust_level": "observer",
     "target_zones": ["default"]
   }
   ```
   `forward.json` says which decisions of this master go to the peer. `only_local` is `true` by default: only own
   decisions are sent.
   ```json
   {
     "only_local": true,
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400
   }
   ```
   Scenario names are those of `scenarios/default.toml` or of your own scenario package. Manual blocks have no
   scenario; they are checked under the pseudo-scenario `manual`. They are accepted only if `accept.json` lists `manual`,
   and forwarded only if `forward.json` lists `manual` or has no `scenarios` list.

   Optional: `--rate-limits <file>`, a JSON object with the keys `messages_per_minute`, `message_burst`,
   `verify_per_minute` and `verify_burst`. Unknown keys are refused. Without it, the defaults apply.

   The same import is possible with the REST API (`POST /api/v1/peers/preview`, then `POST /api/v1/peers`) and on the
   panel page **Peers**.

3. **Check the peer.**
   ```sh
   swarmblockctl peer list
   swarmblockctl peer show master-b
   ```
   The peer ID is the `master_id` of the other master. `peer show` gives the connection state, role, receive mode,
   trust and the policies.

4. **Open receiving after observation.** `observe` only stores what the peer sends, for display. After a period in
   which the decisions look right, switch to `apply`:
   ```sh
   swarmblockctl peer update master-b --receive-mode apply
   ```

Operation of a peer:

```sh
swarmblockctl peer disable master-b             # deactivates the peer and disconnects its streams
swarmblockctl peer enable master-b
swarmblockctl peer withdraw master-b            # emergency stop: withdraws all decisions adopted from this peer
swarmblockctl peer remove master-b              # removes the peer; its key goes onto the revocation list
swarmblockctl peer remove master-b --keep-key   # removes the peer, its key stays valid (a re-import is possible)
```

`peer remove` and `peer withdraw` ask for confirmation unless `--yes` is given. `peer update` also changes
`--endpoint` (the address this master dials) and `--tls-server-name` (the name it checks).

Notes:

- **Who dials.** If both masters have a `peer_endpoint`, the master with the lexicographically smaller `master_id`
  dials the other one. A master without `peer_endpoint` dials every peer that has an endpoint; this is how
  sub-masters that cannot be reached from outside work (see 11.2). Both sides must import each other.
- **Receive modes.** `apply` adopts the decisions that pass the quorum, `observe` only stores them, `none` discards
  them. Start with `observe`.
- **Quorum of the zone.** A decision from a peer becomes a block only if the zone's `peer` policy is met: `k_peer`
  votes that are not single sources (default 2), with a weight sum of at least `t_peer` (default 1.0). Set these in the
  zone policy with `PUT /api/v1/zones/{zone}/policy` or in the policy editor of the panel. A single source adds weight
  but never counts alone.
- **`operator_id`.** Votes of masters with the same operator count as one vote.
- **Trust.** The levels `untrusted`, `observer`, `trusted` and `core` are set on import or with `peer update`, and the
  trust score is set with `--trust-score`. The `trust` section of the zone policy sets how the trust of a peer changes
  later (`gain_per_confirmation`, `penalty` and others).
- **Roles.** `peer` is an ordinary master. `upstream_community` is the community master of a sub-master (11.2 and
  11.6). `downstream_submaster` is a sub-master of a community master; only this role may be a canary.
- **Manual blocks.** A narrow manual block (not admin-wide) is shared with peers that have `send_enabled`, as a single
  source. Admin-wide blocks never leave the master. Removing a shared block sends the withdrawal to the peers.
- **Review of confirmed community decisions.** A community decision that disputes contest after its confirmation is
  shown with `review_needed: true` in `GET /api/v1/community`. It stays active until an administrator withdraws it with
  `POST /api/v1/community/decisions/{id}/withdraw`, with an optional JSON field `reason` of at most 256 characters.
  The ID is the `observe_id` or `block_id` of the decision in `GET /api/v1/community`. The response is 204 on success,
  404 for an unknown or expired decision, 409 if it is already withdrawn, and 403 for a user without the admin role.
  No contributor loses trust in this case.

### 11.2 Community master with sub-masters and canaries

A community master gathers block decisions of its sub-masters (role `downstream_submaster`). It creates a community
decision only when several independent operators report the same target. The decision first goes out as an
**observe** version to a canary sub-master. After the canary period it becomes a **block** version for all
sub-masters. A sub-master pins the community master as `upstream_community`; whether a community block is enforced
alone is decided by its own zone policy (step 5).

**No community decision appears before at least `k` independent operators** (distinct `operator_id` values) are
involved. A single operator can never form a quorum.

1. **Prerequisites**
   - A separate master for the community master, with its own `init` (its own CA and keys).
   - `peer_listen` and `peer_endpoint` reachable from the sub-masters that listen (see 11.1; a sub-master without an
     endpoint is covered in step 4).
   - One `operator_id` per participating operator. There is no ASN weighting; the operator is the only independence
     criterion.

2. **Enable `[community]` on the community master.** Only `enabled = true` is required; the other keys are shown with
   their defaults. The section is checked when the master starts.

   ```toml
   [community]
   enabled = true
   k = 3                              # independent operators per scenario (default 3, minimum 2)
   t = 1.0                            # sum of the vote weights per scenario (default 1.0)
   max_weight_per_vote = 0.6          # cap of one vote, must be below t (default 0.6)
   window = "1h"                      # time in which contributions count together (default "1h")
   canary_period = "1h"               # observation time before promotion, at least "10m" (default "1h")
   canary_required = true             # promote only after a canary sub-master has acknowledged the observe version (default true)
   k_dispute = 3                      # disputing operators, 2 <= k_dispute <= k (default 3)
   t_dispute = 0.8                    # sum of the dispute weights, must be above max_weight_per_vote (default 0.8)
   max_new_per_hour = 200             # new community decisions per hour (default 200)
   max_new_per_operator_per_hour = 50 # new decisions per operator and hour (default 50)
   max_covered_addresses = 20000      # covered address units of active decisions (default 20000)
   ```

   More keys with their defaults: `single_source_weight` (`0.1`, the maximum weight of a single-source vote),
   `max_per_sender` and `max_per_voter` (`1000`), `max_candidates` and `max_decisions` (`10000`), `max_ttl` (`"24h"`),
   `dispute_pause` (`"30m"`), `dispute_pause_max` (`"24h"`), `dispute_min_trust` (`0.2`), `dispute_max_per_hour`
   (`10`), `withdraw_cooldown` (`"24h"`), `decision_retention` (`"7d"`), `penalize_contributors_on_withdraw` (`true`),
   `trust_penalty` (`0.1`) and `trust_penalty_interval` (`"10m"`).

   The master refuses to start if `k < 2`, `k_dispute < 2` or `k_dispute > k`, `max_weight_per_vote >= t`,
   `t_dispute <= max_weight_per_vote`, `canary_period < 10m`, or `dispute_pause_max < dispute_pause`.

   A community never decides on a protected target. Protected are the built-in never-block networks, the admin networks,
   this master's own addresses, the addresses of its peers, the global allowlist (`PUT /api/v1/allowlist/global`) and
   the known services with `scope = "community"`. Search engines, CDNs, root servers and large resolvers are not built
   in: put them into one of these lists. A known service is declared in `master.toml` and managed as in section 9.4:

   ```toml
   [[known_services]]
   name = "search-crawler"
   scope = "community"                          # protects the community master only; not put into the zone allowlists
   urls = ["https://vendor.example.org/networks.json"]
   ```

   `urls` must be HTTPS.

3. **Exchange offers and import the sub-masters.** Compare the fingerprints out of band, as in 11.1.

   - On the community master, export its offer (offline, as in 11.1):
     ```sh
     sudo -u swarmblock-master /usr/bin/swarmblock-master peer export --config /etc/swarmblock/master.toml --out /tmp/offer-community.json
     ```
   - On the community master, import each sub-master with role `downstream_submaster`, its own `operator_id` and sending
     enabled. The community counts a sub-master's contribution only if the sub-master's receive mode is `apply`;
     contributions of a sub-master with `observe` or `none` are not counted. Set `apply` for a sub-master once it is
     trusted:
     ```sh
     swarmblockctl peer add offer-submaster-a1.json \
       --role downstream_submaster --operator-id operator-a \
       --trust-score 0.5 \
       --send-enabled true --receive-mode apply
     ```
     `--trust-score` is the vote weight of the sub-master, cut to `max_weight_per_vote`. A sub-master with trust 0
     contributes nothing.
   - Set `--canary true` on at least one sub-master (only role `downstream_submaster` accepts it). A sub-master that
     becomes a canary later is set with `swarmblockctl peer update submaster-a1 --canary true`.
   - On each sub-master, import the community master with role `upstream_community`. Its decisions are sent up with
     `--send-enabled true`; the receive mode starts with `observe`:
     ```sh
     swarmblockctl peer add offer-community.json \
       --role upstream_community \
       --send-enabled true --receive-mode observe \
       --accept-policy accept-community.json
     ```
     Community versions are adopted under the accept policy of this peer, as for any peer decision (same format as
     `accept.json` in 11.1). Without `--accept-policy`, nothing is adopted. After the observation period, switch to
     `apply`: `swarmblockctl peer update community-c --receive-mode apply`.

4. **Sub-masters that only dial out.** A sub-master that cannot be reached from outside sets neither `peer_listen` nor
   `peer_endpoint`. It dials the community master itself and receives the community versions over its own
   connection (poll or push). The community master does not need to reach it. Its `master.toml` needs only its own
   `master_id`, `operator_id` and the other settings of chapter 3. In the import on the community master, the
   sub-master has no endpoint; the community master then waits for the sub-master to connect.

5. **Community blocks on a sub-master.** On a sub-master, the zone policy decides whether a community block counts
   alone. Its `peer` section needs `"community_counts_as_quorum": true` (default `false`), and the trust score of the
   community peer must reach `t_peer` (default `1.0`). Raise the trust only if the zone should accept community
   blocks alone:
   ```sh
   swarmblockctl peer update community-c --trust-score 1.0
   ```
   A community block counts alone only if all of these hold:
   - the sender has role `upstream_community` and is the origin of the block (no relay, no hops);
   - the decision is a block, not an observe version, and it is not a single source;
   - the trust score of the community peer reaches `t_peer`.

   Otherwise the block is one vote of the zone's normal peer quorum, so a community peer with a low score never counts
   alone. The accept policy, `min_score`, the allowlists and the never-block set still apply. The audit entry
   `decision.adopt` of the sub-master records the reason in the field `quorum`: `peer_quorum` or
   `community_counts_as_quorum`.

6. **How the consensus decides.** These are the rules of the community master:
   - **Quorum per scenario.** A scenario is confirmed when at least `k` independent operators list it and the sum of
     their vote weights reaches `t`. Votes for other scenarios neither help nor disturb this quorum. Votes that share an
     identity (an operator or a master) count once.
   - **Disagreement.** If the votes reach `k` and `t` in total, but no single scenario is confirmed, the outcome is
     `scenario_disagreement`. No decision is created; the candidates stay open until they expire or more votes arrive.
   - **Median.** The score and the lifetime of a block are the median of the independent operators. With two operators,
     the lower value counts. Recommendation: `k >= 3`, so that one operator cannot set the values alone.
   - **Lifetime.** A report whose remaining life is not longer than the canary period is refused (`expired`). A vote
     whose remaining life has fallen to the canary period no longer counts. With `canary_required = false`, the bound
     is one second.
   - **Limits.** An operator at its own hourly limit (`max_new_per_operator_per_hour`) is left out for this target only;
     the other operators keep their candidates. A global limit (`max_new_per_hour`, `max_covered_addresses`) refuses the
     decision and keeps all candidates.
   - **Relays.** A relayed vote cannot replace a direct vote of the same operator. A relayed vote costs the relay no
     trust. Only the origin of a vote is penalized, and only for hits of its own allowlist or of its own clients.
   - **Wider report.** A report for a wider target than an existing decision does not confirm it and creates no second
     decision. Only a decision that covers the report confirms it.
   - **Promotion.** With `canary_required = true`, a decision is promoted only when a canary sub-master has acknowledged
     the observe version and the canary period has passed since that delivery. A sub-master that becomes canary later
     receives the observe version of each decision that is still in the canary stage. After promotion, every sub-master
     receives the block version.
   - **Pause and withdrawal.** A single manual dispute pauses a decision for `dispute_pause`, up to `dispute_pause_max`
     in total. A dispute quorum of `k_dispute` operators whose weights reach `t_dispute` withdraws a decision that is not
     confirmed, and the target is locked for `withdraw_cooldown`. A confirmed decision is not withdrawn automatically; it
     goes to review (`review_needed`, see 11.1).
   - **Disputes.** A dispute is accepted only from a downstream sub-master with receive mode `apply`, an operator ID and a
     trust score of at least `dispute_min_trust`, and only if it comes from its origin. Automatic disputes come only
     from a sub-master whose own allowlist or own client was hit, and they go only to the upstream master that sent
     the decision. They never pause or withdraw anything. Manual disputes come from operators and have their own
     budget per operator and hour, `dispute_max_per_hour`.
   - **Refusals.** A refused contribution is audited once per 10 minutes for each peer and reason. Rate-limited disputes
     are audited the same way.

7. **Check that it works**
   - `swarmblockctl community status` shows the open candidates, the canary and distributed decisions and the disputes.
     The same view is at `GET /api/v1/community` and on the panel page **Community** (role `viewer` or higher).
   - `swarmblockctl peer list` and `swarmblockctl peer show <peer-id>` show the connection state, role, receive mode and
     trust of each peer.
   - Audit entries of the community master: `community.decision_created`, `community.decision_promoted`,
     `community.decision_confirmed`, `community.decision_withdrawn`, `community.dispute`, `community.dispute_review`,
     `community.contribution_rejected`, `community.limit_exceeded` and `community.trust_penalty`. Of a sub-master:
     `decision.adopt` (field `quorum`), `decision.withdraw` and `peer.reject`.
   - Metrics: `swarmblock_peer_decisions_adopted_total` and `swarmblock_peer_decisions_withdrawn_total` (label `zone`),
     and `swarmblock_peer_messages_total` (label `result`). There are no community-specific metrics and no community
     alarms.

8. **Common problems**

   | Symptom | Cause and check |
   |---|---|
   | No community decision at all | Fewer than `k` distinct `operator_id` values with a vote. Check that each sub-master has receive mode `apply` and a trust score above 0. |
   | Candidates stay open | Votes that do not reach `k` for one scenario, or `scenario_disagreement`. Check which scenarios the sub-masters report. |
   | Decision stays in the canary stage | No canary sub-master has acknowledged the observe version, or the canary period has not passed. Check `--canary true` on a connected sub-master. |
   | Community block pending on a sub-master | The zone does not set `community_counts_as_quorum`, or the trust score of the community peer is below `t_peer`. The normal quorum then needs `k_peer` votes. |
   | `peer.reject` on a sub-master | A message was refused, for example with reason `bad_signature`. Compare the fingerprints of the offer again. |
   | Peer does not connect | Neither side can reach the other's endpoint, or the two sides have not imported each other. The side with the smaller `master_id` dials. |
   | Confirmed decision under review | The administrator decides with `POST /api/v1/community/decisions/{id}/withdraw` (see 11.1). |

### 11.3 Access master with portal

An access master serves small masters: small setups without an operator of their own. It holds the accounts, issues
enrollment tokens and runs the portal, where people register and sign in with an e-mail link or with OIDC (11.4). It
is a normal master with `[access] enabled = true`.

The access master pins its community master: `community_id` names it, and `community_key_file` holds its public key.

1. **Get the community key.** On the community master, export the offer (11.2, step 3) and copy it to the access
   master. The offer holds the public key as base64 inside the signed envelope. This command decodes it into the raw key
   file. It needs `python3`:
   ```sh
   python3 -c 'import base64, json, sys
   env = json.load(open(sys.argv[1]))
   offer = json.loads(base64.b64decode(env["payload"]))
   sys.stdout.buffer.write(base64.b64decode(offer["public_key"]))' /tmp/offer-community.json \
     | sudo tee /etc/swarmblock/community-c.pub > /dev/null
   sudo chmod 0644 /etc/swarmblock/community-c.pub
   wc -c /etc/swarmblock/community-c.pub
   ```
   Expected output: `1984 /etc/swarmblock/community-c.pub`. The file is binary: the Ed25519 and the ML-DSA-65 public key.
   Its key ID equals the `key_id` of the offer. A file of another length is refused at start.

2. **Configure `[access]` and `[access.portal]`** in `master.toml` of the access master. Add these keys to the file of chapter 3
   and keep its `master_id` and `data_dir`. A key that already exists is changed, not added a second time.

   ```toml
   operator_id = "operator-x"
   server_names = ["access.example.org"]
   enroll_public_endpoint = "access.example.org:7444"

   [access]
   enabled = true
   zone = "access"                                   # zone of the access decisions (default "access")
   endpoint = "access.example.org:7444"              # host:port of the enrollment listener as small masters reach it
   client_endpoint = "access.example.org:7443"       # host:port of the client listener as small masters reach it (required)
   community_id = "community-c"                      # master_id of the community master
   community_key_file = "/etc/swarmblock/community-c.pub"
   reregister_cooldown = "7d"                        # waiting time after a self-deletion (default "7d")

   [access.portal]
   enabled = true
   listen = "0.0.0.0:8444"                           # TLS listener of the portal
   public_url = "https://portal.example.org"         # https, without a path
   cert_file = "/etc/swarmblock/portal.crt"          # TLS certificate of the portal
   key_file = "/etc/swarmblock/portal.key"
   link_ttl = "15m"                                  # lifetime of a sign-in link (default "15m")
   trusted_proxies = []                              # reverse proxies whose X-Forwarded-For counts
   dot_insensitive_domains = ["gmail.com"]           # default ["gmail.com"]
   plus_insensitive = false                          # default false

   [access.portal.smtp]
   host = "smtp.example.org"
   port = 465
   from = "accounts@example.org"
   implicit = true                                   # TLS from the first byte (port 465); false: STARTTLS is required
   username = "swarmblock"
   password_file = "/etc/swarmblock/smtp-password"
   ```

   - `access.endpoint` is the address of the enrollment listener (`enroll_listen`, default port `7444`) as small masters
     reach it. The join of a small master runs on this listener.
   - `access.client_endpoint` is the address of the client listener (`client_listen`, default port `7443`) as small masters
     reach it. After the join they exchange messages and renew their certificate there. Without this key the access master
     refuses to start.
   - The portal needs `smtp` or at least one `[[access.portal.oidc]]` provider (11.4). The master refuses to start with
     neither.
   - With `enabled = false` in `[access.portal]`, the access master runs without a portal. Small masters can still join
     with a token that an administrator issues (step 3).
   - `trusted_proxies` lists the reverse proxies in front of the portal (addresses or prefixes). Only their
     `X-Forwarded-For` names the client; other peers are never trusted.
   - `disposable_domains_file` (optional) names a file with disposable e-mail domains that are refused.

   Secret files (`password_file`, `client_secret_file`) and the community key file are read only if they are regular
   files, without symlinks, owned by root or by the user that runs the master. Secret files must have no permission
   for group or others, for example mode `0600`.

   Start the master and check the log:

   ```sh
   sudo systemctl restart swarmblock-master.service
   sudo journalctl -u swarmblock-master.service -n 20 --no-pager
   ```

   The access zone is created at the first start, with the default policy. The master refuses to start if the e-mail
   canonicalization differs from the one stored at the first start; the error names `dot_insensitive_domains` and
   `plus_insensitive`. Restore the values that were in use. The rules must not change after the first registration.

3. **Create the first account and a token.** Run this on a workstation with `swarmblockctl` configured for the access
   master. The e-mail address is read from a file, never passed as an argument:
   ```sh
   printf '%s\n' 'person@example.org' > /tmp/identity.txt
   swarmblockctl access create --identity-file /tmp/identity.txt
   rm /tmp/identity.txt
   swarmblockctl access list
   ```
   `access list` shows the accounts with the identity masked. Take the account ID from it and issue an enrollment token.
   The token is printed once, on stdout. Store it in a file with mode `0600`:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   People can also register themselves in the portal; their accounts then appear in `access list`.

4. **Administer accounts**

   ```sh
   swarmblockctl access show <account-id>
   swarmblockctl access stats <account-id>
   swarmblockctl access suspend <account-id>
   swarmblockctl access resume <account-id>
   ```

   `access show` prints the account with its keys and counters as JSON; `access stats` prints the counters. `access
   suspend` and `access resume` stop and restore an account. `access remove <account-id>` removes it. With `--ban` it also
   creates a block entry; for a legacy account, `--identity-file <file>` together with `--ban` takes the address for that entry from the file.

5. **Lift a ban.** An administrator lifts the block entry of an address. The address is read from a file, or from stdin
   with `-`, and is never passed as an argument:
   ```sh
   printf '%s\n' 'person@example.org' | swarmblockctl access unban -
   ```
   The lifting is written to the audit log (`access.ban_removed`). Afterwards the address can register again, unless a
   waiting period after a self-deletion is still running.

### 11.4 OIDC sign-in at the portal

By default the portal signs users in with a one-time e-mail link. In addition, you can connect identity providers with
OpenID Connect (OIDC), for example Google, Microsoft Entra, GitLab or Keycloak. Without `[[access.portal.oidc]]`
entries, only the e-mail link is offered.

Only providers with OIDC discovery are supported: they publish their endpoints and keys under
`<issuer>/.well-known/openid-configuration`. GitHub is not supported, because it offers no OIDC for user sign-in.

**Network targets.** The master checks every address it connects to (discovery, keys and token):

- Public addresses are allowed.
- Private addresses (for example 10.x, 172.16.x to 172.31.x, 192.168.x, IPv6 fc00::/7) are allowed only for the host of
  `issuer_url`. A provider in the internal network works if its endpoints are on that host.
- Loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10, for example the metadata service of a cloud provider)
  and multicast addresses are always refused.
- The connection to a provider is direct. The environment variables `HTTP(S)_PROXY` are not used.

#### 11.4.1 Configuration

```toml
[[access.portal.oidc]]
name = "google"                              # unique; the button of the provider is named after it; no "/"
issuer_url = "https://accounts.google.com"   # https only
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/etc/swarmblock/oidc-google-secret"
allowed_email_domains = ["gmail.com"]        # required: the e-mail domains this provider may vouch for

[[access.portal.oidc]]
name = "keycloak"
issuer_url = "https://sso.example.org/realms/main"
client_id = "swarmblock"
client_secret_file = "/etc/swarmblock/oidc-keycloak-secret"
allowed_email_domains = ["example.org"]
```

- `name` is the label of the sign-in button and part of the start path (`/oidc/<name>/start`). Names must be unique.
- `allowed_email_domains` is **required**: without it the master does not start. Each entry is one exact domain; it
  does not cover subdomains, so `example.org` does not allow `mail.example.org`. An address from another domain is
  refused (audit reason `domain`).
- `allowed_email_domains = ["*"]` allows all domains. Use it only with providers that really verify addresses. With a
  self-hosted Keycloak or GitLab with open registration, or with a domain that someone else can register, an attacker
  can create `victim@example.org` at that provider. Therefore set the list for each provider individually.
- The client secret is never in the configuration, but in `client_secret_file`: a regular file with no permission for
  group or others, at most 4 KiB. The secret does not end up in logs or in the audit.
- The discovery document is read when the master starts. A provider that cannot be reached is retried every minute; the
  portal runs without it meanwhile, and its button is not shown. After a successful discovery the document is not read
  again: restart the master after a change of the provider's endpoints.

#### 11.4.2 Register the redirect URI with the provider

All providers use one callback path, derived from `public_url`:

```
<public_url>/oidc/callback
# example: https://portal.example.org/oidc/callback
```

Enter exactly this URI as the authorized redirect URI at the provider, with the same scheme, host and path. The login
uses the authorization code flow with PKCE. The client secret belongs to a web application at the provider.

#### 11.4.3 What is accepted

- **Only verified e-mail addresses.** The ID token must carry `email` and `email_verified: true`. Without a confirmed
  address there is no sign-in (audit reason `email_unverified`).
- **Providers without `email_verified`** (for example Microsoft Entra in a company tenant) can be accepted with
  `trust_unverified_email = true`. A missing claim is then accepted; an explicit `false` is always refused. Use this
  switch only for tenants that belong to your organization, and only with the tenant's own domains:
  ```toml
  [[access.portal.oidc]]
  name = "entra"
  issuer_url = "https://login.microsoftonline.com/<tenant-id>/v2.0"
  client_id = "<application-id>"
  client_secret_file = "/etc/swarmblock/oidc-entra-secret"
  allowed_email_domains = ["example.org"]
  trust_unverified_email = true
  ```
  **Warning:** with this switch you trust the provider to verify the addresses of these domains. An account on these
  domains can then be created without a confirmed address.
- **Disposable addresses** (list `disposable_domains_file`) are refused at OIDC sign-in too (audit reason `disposable`).
- **Banned identities** are refused. Both the e-mail address and the provider account (issuer and subject) can be banned
  (audit reason `banned`).
- **The waiting period after a self-deletion** applies to OIDC sign-ins too (audit reason `cooldown`).
- **Signing algorithms.** The ID token must be signed with `ES256`, `ES384`, `RS256` or `EdDSA`. Tokens with `alg: none`
  and HMAC tokens are refused.

#### 11.4.4 One account, two ways to sign in

An account belongs to one e-mail address, whichever way its owner signs in:

- A person who registered with an e-mail link and later signs in with OIDC using the **same verified address** gets the
  **same account**. At the first OIDC sign-in the provider account is bound to it, and the owner is told by e-mail
  (audit action `access.oidc_bound`). That e-mail names the provider and contains neither the subject nor a token.
- A new person who signs in with OIDC creates an account if the address is still unknown.
- A provider account (issuer and subject) is bound to exactly **one** account. If it later shows a **different** address,
  the sign-in is refused (reason `other_address`). No second account is created. The same applies if the account is
  already bound to another provider account (reason `other_subject`).
- The binding is stored as a keyed hash, never in plain text. A refused sign-in of an address that is already known is audited
  as `access.oidc_rejected` with the provider, the reason and a short hash of the address, at most once per address and hour.
  The address itself is never written.

#### 11.4.5 Verify operation

- The sign-in page shows one link per provider that is ready. Without a ready provider, only the e-mail link is shown.
- The discovery document of a provider can be checked with
  `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- A failed login shows only a generic message. The audit entry `access.oidc_rejected` (field `reason`) holds the refusals
  of a known address: `banned`, `other_address`, `cooldown`, `rate_limited` and `other_subject`. Refusals before the address
  is known (for example `email_unverified`, `domain`, `disposable` or a failed token exchange) are not written to the audit log.

### 11.5 Lift a ban

The block entry of an address is lifted with `swarmblockctl access unban -`, as described in 11.3, step 5.

### 11.6 Small master joins a community through an access master

A small master is an ordinary master of chapters 1 to 10 without an operator of its own. It joins a community through
an access master (ADR-0014). After the join, the community master is a peer of the small master with role
`upstream_community`. A master can join only if it is not an access master and does not run the community role
(`[community] enabled = false`).

1. **Prepare the small master.** Install and initialise it as in chapters 3 and 4, with its own `master_id` and its own
   admin API (`admin_listen` and an API token, configured for `swarmblockctl` as in chapter 4.2). It needs no `[access]`
   section and no `[community]` section.

2. **Get a token from the access master.** The token belongs to an account of the access master (11.3, step 3). Run this
   on the workstation configured for the access master:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   A token is used once. Delete the file after the join.

3. **Join.** Run the command on the workstation configured for the small master (its admin API is set in `ctl.toml`, as
   in chapter 4.2):
   ```sh
   swarmblockctl community join \
     --token-file /tmp/join-token.txt \
     --send --receive-mode observe \
     --accept-policy accept-community.json
   rm /tmp/join-token.txt
   ```
   - `--token-file` is the token of step 2; `-` reads it from stdin.
   - `--send` sends this master's block decisions to the access master, and through it to the community. Without it, the
     small master only receives.
   - `--receive-mode` is `apply`, `observe` or `none` for the community proposals. Start with `observe`.
   - `--accept-policy` (JSON file, same format as `accept.json` in 11.1) limits which relayed proposals are adopted.
     Without it, none is adopted.

   The output names the access master, the account ID and the community master. The private key of the small master stays
   in its key store, and the certificate of the small master renews itself.

4. **Check the join**

   ```sh
   swarmblockctl peer list
   swarmblockctl peer show <community-master-id>
   ```

   The community master appears as a peer with role `upstream_community`. The panel page **Community** has a form for the
   join with the same options.

5. **Leave.** Leaving withdraws the decisions adopted from the community and removes the peer, the membership and the
   credentials of the small master. Joining again needs a new token:
   ```sh
   swarmblockctl community leave
   ```
   The command asks for confirmation; pass `--yes` in scripts.

Notes:

- **Joining again.** Community blocks that the small master had adopted before it left are not adopted again after a new join.
  They are missing until they expire (`max_ttl` of the community master, default 24 hours).
- **Do not disable the peer for long.** While the community peer is disabled, the small master does not renew its certificate.
  Once it has expired, only leaving and joining again with a new token helps. To stop only the receiving, set
  `swarmblockctl peer update <community-master-id> --receive-mode none`.

---

## 12. Troubleshooting

Find the message you see in the left column. The middle column names the usual cause. The right column says what to do.
Messages are quoted as the programs print them. Text after `...` varies.

| Message or symptom | Cause | Fix |
|---|---|---|
| `unknown key in <file>: <key>` (master) or `unknown key <key>` (client, enforcer) | a misspelled or moved key | compare with the tables in 3.3, 6.2 and 6.4; a key in the wrong table is also unknown |
| `passphrase must be at least 16 characters` | the passphrase is too short | create a new passphrase (3.2.1 or 3.1.1) before `init`; an initialised master cannot change it in this version |
| `no passphrase: set passphrase_file or use a systemd credential` | `master.toml` has no `passphrase_file`, and no credential is passed | set `passphrase_file` (3.2.2, 3.1.2) |
| `read passphrase: ...` with a mode or owner message | the file is readable by group or others, or not owned by the user that runs the master | `sudo chown swarmblock-master:swarmblock-master` and `chmod 0600` on the file |
| `master already initialised` | `init` ran a second time | normal; do not run `init` again |
| `token file: file ...: mode 644 is too permissive` (`swarmblockctl`) | the token file is readable by others | `chmod 0600 <file>`; create it with `install -m 0600` |
| `user create ... mode 644 is too permissive` | the password file has the same problem | `chmod 0600` on the password file |
| `422 unprocessable: invalid policy: ... allow_single_client: max_trust * per_client_cap (1.8) must reach t_local (3)` | `allow_single_client` is on, but one client cannot reach the threshold | set `per_client_cap` to 4 (5.3) or give up the single-client mode |
| `307 Temporary Redirect` on `client approve` | the client ID is empty, so the path has no ID | take the ID from the first column of `client list --zone default` (5.4) |
| `client list` shows no rows after enrollment | the token was not used, or the enrollment failed | repeat 6.3 with a new token; read the output of `enroll` |
| `error: service user swarmblock: ... unknown user swarmblock` (enroll as root) | the packages' users were not created | run 2.1 or the `sysusers` step of 3.2.1 |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | the enforcer is not running, or the command runs as another user | start `swarmblock-enforcer.service`; run the status command with `sudo -u swarmblock` |
| `the enforcer needs CAP_NET_ADMIN` | the enforcer was started without the capability | start it through `swarmblock-enforcer.service` (its unit sets `CAP_NET_ADMIN`) |
| enforcer does not start, `master_endpoints` error | `master_endpoints` is missing or lists a host name | list the master's IP address literal (6.4) |
| `scenario package: open ... permission denied` (client log) | the package file is mode `0600` (for example written under `umask 077`) | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, then restart the daemon |
| `scenario package: open ... (symlinks are refused)` | the path is a symbolic link | put a regular file at the path |
| `master.pub` present, enforcer reports an error reading the key | the file is mode `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` (6.3) |
| client log: `master reachable`, then `enforcer did not accept the addresses` and a reconnect loop | the enforcer is missing, so the daemon cannot protect the master's addresses | start the enforcer first (6.6) |
| client log: `heartbeat: /v1/heartbeat: HTTP 429` | the master's rate limit for heartbeats; it follows a reconnect loop | fix the loop first; the limit is per client (`[limits]`) |
| client log: HTTP `401` against the master, repeated | the client is pending approval | normal until the approval (5.4) |
| the test lines are in the file, but no decision appears | the file was written before the daemon started (the daemon reads a log from its end); or the policy blocks | write the lines after the daemon starts (8.2, 8.7); check the policy (8.3) |
| `refused: unknown scenario` (or reason `unknown` in the audit log) | the scenario name is not in the zone policy | rename the scenario, or add the name to the policy (7.2) |
| `decision list` is empty after the second burst | the policy: the score is under `t_local`, the trust is under 0.3, or the span is under `min_span_secs`, or the zone has more than one client with k above one | check the four conditions of 5.2 with `zone policy get` and `client list` |
| `alarm` in `client list` (ALARM column) | an open alarm | read 9.2 for the name in `audit`; the first action is in the table |
| `enforcer_unreachable`, `enforcer_list_expired` | the enforcer or the connection to the master is down | check `systemctl status` of both services and the network to port 7443 |
| `dry_run_unrequested` | the client's enforcer runs in dry run, the master did not ask | set `dry_run = false` in `enforcer.toml`, restart the enforcer (9.3) |
| `known_service_failed` | the vendor list cannot be read | check the URL from the master host with `curl -I` (9.4) |
| `docker-reader`: `216/GROUP` | Docker is not installed, so the group `docker` does not exist | install Docker, then start the reader again (2.1) |
| `ss -ltn` shows no `:7443` or `:7444` listener | the master did not start, or it stopped at start | `journalctl -u swarmblock-master.service -n 50 --no-pager`; the usual cause is one of the messages above |
| `admin listen ... is not loopback and not inside admin_allowed_networks` | the admin address is outside the admin networks, or it is `0.0.0.0` | give the interface address inside `admin_allowed_networks` (4.3) |
| `admin listen ... without certificate: plain HTTP is allowed on loopback only` | a non-loopback admin address without certificate | set `admin_cert_file` and `admin_key_file`, or use `127.0.0.1` |
| `enroll_public_endpoint host ... must be one of server_names` | the host of the endpoint is not in the certificate names | add the host to `server_names` and restart the master |
| `swarmblockctl` TLS error or `X25519MLKEM768` refusal | the admin server does not negotiate post-quantum key exchange | use the current Go-built server; the client refuses classical TLS by design |
| `docker compose` cannot read the passphrase | the secret file belongs to another user than 65532 | `sudo chown 65532:65532` on the secret file (3.1.1) |
