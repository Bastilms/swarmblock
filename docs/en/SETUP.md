English | [Deutsch](../de/SETUP.md)

# swarmblock – Setup guide (reference)

> **New setup, not an upgrade.** The Go version does not update the Rust version (0.1.2). A Go installation is a new
> setup: new keys, new database, and every client and bouncer registers again. Do not take anything from a Rust
> installation (keys, database, `swarmblockd` configuration).

This page is the reference: an overview, the commands, and the keys that are the same for all installations. The
step-by-step guides are in the documents below. Copy the commands in the order given. Values in angle brackets such as
`<master-host>` must be replaced with your own values before you run the command. Keys and defaults come from the code:
`internal/master/config.go`, `internal/client/config.go`, `internal/enforce/config.go`, `internal/bouncer/config.go` and
the command help in `cmd/*/main.go`. [ARCHITECTURE.md](ARCHITECTURE.md) explains how the parts work together.

Contents:

1. [Overview](#1-overview)
2. [swarmblockctl](#2-swarmblockctl)
3. [Users and roles](#3-users-and-roles)
4. [Zone, policy and enrollment token](#4-zone-policy-and-enrollment-token)
5. [Client](#5-client)
6. [Scenarios](#6-scenarios)
7. [Test attack](#7-test-attack)
8. [Operation](#8-operation)
9. [Bouncer](#9-bouncer)
10. [Peering, community master, access master](#10-peering-community-master-access-master)
11. [Keys of master.toml](#11-keys-of-mastertoml)
12. [Troubleshooting](#12-troubleshooting)
Appendix: [A. Build from source](#a-build-from-source), [B. Client packages from source](#b-client-packages-from-source),
[C. Private registry](#c-private-registry), [D. Nginx panel (not needed)](#d-nginx-panel-not-needed)

---

## 1. Overview

### 1.1 What runs where

```
 Clients and bouncers                                    Administrators
 ┌──────────────────────────┐                            ┌──────────────────────────┐
 │ swarmblock-client daemon │ --- 7443 mutual TLS ------>│                          │
 │  (logs, detection)       │      signals, heartbeats,  │ swarmblock-master        │ <-- 8443, loopback
 │                          │      signed block lists    │  (scoring, blocks,       │     swarmblockctl,
 │ swarmblock-enforcer      │ --- 7444 once, token ---> │   storage, lists)        │     panel
 │  (local, nftables)       │      enrollment            │                          │
 └──────────────────────────┘                            └──────────────────────────┘
                                                                 ^
 Remote bouncer (chapter 9) ----- 7443 / 7444 -------------------┘
 Monitoring ----- 9464 (metrics, loopback by default) ----> master
```

- The client daemon reads logs, detects attacks and sends signals to the master over port 7443 (mutual TLS).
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

### 1.3 Which guide do you need

| I am setting up | Guide |
|---|---|
| the master with Docker Compose and the web panel | [MASTER-DOCKER.md](MASTER-DOCKER.md) (quick start: [QUICKSTART.md](QUICKSTART.md)) |
| the master as a systemd service on a Linux host | [MASTER-SERVICE.md](MASTER-SERVICE.md) |
| a client on a Linux host (daemon, enforcer) | [CLIENT.md](CLIENT.md) |
| a remote bouncer, a bouncer agent (FreeBSD, Windows) | chapter 9 |
| peering, a community master or an access master | chapter 10 |

You choose one master guide, once. The commands for the master are only in that guide; this reference points there.

### 1.4 Checklist

The order for a new installation:

- [ ] Set up the master: [MASTER-DOCKER.md](MASTER-DOCKER.md) or [MASTER-SERVICE.md](MASTER-SERVICE.md), until `master running`.
- [ ] Set up `swarmblockctl` (chapter 2) and create the first panel user (chapter 3).
- [ ] Create a zone and check the policy (chapter 4).
- [ ] Distribute the scenario package (chapter 6).
- [ ] Set up the client: [CLIENT.md](CLIENT.md) or [QUICKSTART.md](QUICKSTART.md), steps 5 to 8.
- [ ] Approve the client (chapter 4.4).
- [ ] Test attack (chapter 7), then operation (chapter 8).
- [ ] Bouncer (chapter 9), peering (chapter 10), only if you need them.
- [ ] Troubleshooting (chapter 12) when something does not match the expected output.

### 1.5 Requirements

- **Operating system:** Linux for the master and the client. The client runs on FreeBSD and Windows through the bouncer
  agent (chapter 9), not as a client daemon.
- **Architecture:** x86_64 or aarch64 (arm64) for the packages and the images.
- **Firewall:** nftables for the default backend of the client. The iptables/ipset and ufw backends need more tools
  (chapter 5 and [CLIENT.md](CLIENT.md)).
- **Time:** the clocks of all machines must be synchronised (NTP or chrony). Signals older than `signal_window` (10
  minutes by default) are refused. Check with `timedatectl status` and look for `System clock synchronized: yes`.
- **Who needs root:** installation, enrollment (`swarmblock-client enroll` as root) and the firewall. The daemon, the
  master and the bouncer run under their own users.

---
## 2. swarmblockctl

`swarmblockctl` is the admin CLI. It talks to the admin API of the master. You need it on the workstation that manages
the master, and often that workstation is the master host itself.

### 2.1 Installation and ctl.toml

Install the package from the repository, as in [CLIENT.md](CLIENT.md), section "Set up the package repository":

```sh
sudo apt-get install swarmblockctl     # Debian, Ubuntu
sudo dnf install swarmblockctl         # Rocky, Alma, RHEL 9
swarmblockctl --help | head -n 1
```

Expected output: `usage: swarmblockctl [options] <command> [arguments] [options]`.

The master creates the first API token itself. The commands for it are in the master guide (section "First API token"
in the Docker guide, or "swarmblockctl and API token" in the service guide).
Save the token on the workstation with mode 0600, and enter the connection in `ctl.toml`.

`swarmblockctl` reads `~/.config/swarmblock/ctl.toml` by default. Keys: `url`, `ca` and `token_file`. Create the file:

```sh
cat > ~/.config/swarmblock/ctl.toml <<'TOML'
url = "https://master.example.org:8443"
token_file = "/home/<user>/.config/swarmblock/admin.token"
# ca = "/home/<user>/.config/swarmblock/admin.crt"   # only if the certificate is not from a public CA
TOML
```

Replace `<user>` with your user name, and the URL with the address of the admin listener (key
`admin_listen` in the master guide). Without a certificate (loopback only), use `url = "http://127.0.0.1:8443"`. For any other address,
`url` must start with `https://`.

Check the connection:

```sh
swarmblockctl zone list; echo "exit=$?"
```

Expected output: the header line `ZONE  DRY-RUN  DRY-RUN-UNTIL  VERSION` (followed by zones, or alone if no zone
exists yet) and `exit=0`.

Without the file on the workstation, the same check works with flags. Here it uses the token from the master guide and
the certificate of the admin listener:

```sh
swarmblockctl --url https://master.example.org:8443 --ca ~/.config/swarmblock/admin.crt --token-file ~/.config/swarmblock/admin.token zone list
```

Only with `admin_listen` on loopback (`127.0.0.1:8443`, plain HTTP) is the URL `http://127.0.0.1:8443`.

The flags are `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` and `--yes`. Help for the commands:

```sh
swarmblockctl --help
```

The help lists every command. Commands that destroy data ask for confirmation. `--yes` skips the question; use it only in
scripts that you have tested.

### 2.2 Command help and flags

The flags are `--url`, `--ca`, `--config`, `--token-file`, `--token-stdin`, `--json` and `--yes`. Help for the commands:

```sh
swarmblockctl --help
```

The help lists every command. Commands that destroy data ask for confirmation. `--yes` skips the question; use it only in
scripts that you have tested.

---

## 3. Users and roles

### 3.1 First panel user and two-factor code

You create the first user after the first login with the bootstrap token. The master guide shows where this step fits.


Panel users are separate from API tokens. Each user has a password and a TOTP secret. Each sign-in needs the password
and a six-digit code from the authenticator app.

Keep the password (at least 12 characters) in a password manager. There is no command that resets it. Write it into a
file that only you can read, and then create the user:

```sh
install -m 0600 /dev/null ~/.config/swarmblock/password.txt
# write the password into the file, then:
swarmblockctl user create --name alice --role admin --scope master --password-file ~/.config/swarmblock/password.txt
rm -f ~/.config/swarmblock/password.txt
```

Expected output: a line that says the TOTP secret is shown only once, the URI `otpauth://totp/...`, and the line
`totp_secret: <base32-secret>`. Enter the secret into an authenticator app now. It is not shown again.

- The user name is `[a-z0-9._-]`, 1 to 64 characters.
- Roles and scopes: section 3.2.
- If the authenticator device is lost, an admin resets the secret: `swarmblockctl user totp-reset alice`. The new
  secret is shown once.
- To disable a user without deleting them: `swarmblockctl user disable alice`. Use `user enable` to enable them again.

Check the sign-in through the API (replace the values; the code is the six digits from the app). The answer contains the
user name and the role:

```sh
curl -s -X POST https://master.example.org:8443/api/v1/session/login \
  --cacert ~/.config/swarmblock/admin.crt \
  -H 'Origin: https://master.example.org:8443' \
  -H 'Content-Type: application/json' \
  -d '{"name":"alice","password":"<password>","totp_code":"<six digits>"}'
```

Expected output: a JSON object with `"name":"alice"` and `"role":"admin"`. Remove `--cacert` if the certificate comes
from a public CA. Write requests need the header `Origin`. It must be listed in `admin_allowed_origins`, or the master
answers with `403`. For daily work, use the browser for the panel (master guide), not this command.

When the user works, revoke the bootstrap token, so that only personal sign-ins remain:

```sh
swarmblockctl api-token list
swarmblockctl api-token revoke <token-id>
```

`<token-id>` is the value of the column `TOKEN-ID` in the list (without the prefix `swbt1.`). Confirm the question with `y`.

### 3.2 Roles and scopes


Each user and each API token has a role and a scope.

| Role | may |
|---|---|
| `viewer` | read zones, clients, decisions, statistics, the master dry-run status, known services, health and their own session |
| `operator` | as viewer, and in the zone: approve, block, unblock, remove and set the dry run of clients (`client` commands), create enrollment tokens, block and unblock addresses, remove decisions, read and change the zone allowlist, read the policy |
| `admin` | as operator, and: create zones, change policies, switch the zone and master dry run, switch the client dry run, change the global allowlist, confirm known services, users, API tokens, the audit log, set the starting trust of a client when approving it |

The scope limits the role:

- `master`: all zones and the master-wide functions (users, tokens, audit log, global allowlist, master dry run)
- `zone:<id>`: only this zone; master-wide functions are refused

Create a zone operator, for example for a team that manages one zone only:

```sh
swarmblockctl user create --name bob --role operator --scope zone:default --password-file ~/.config/swarmblock/password.txt
```

Use the same password-file method as in 3.1. Removing a user ends their sessions. Disabling them does too.


---
## 4. Zone, policy and enrollment token


A zone is a group of clients that vote together. Clients in one zone see the same blocks. Use one zone per security area.
The zone ID is `[a-z0-9-]`; `master` and `global` are reserved.

### 4.1 Create a zone

```sh
swarmblockctl zone create default
swarmblockctl zone list
```

Expected output of the first command: `zone 'default' created`. The list shows the zone with `DRY-RUN false` and
`VERSION 0`. A zone is created with the default policy. To start with your own policy, pass a file:
`swarmblockctl zone create default --policy policy.json`.

### 4.2 The default policy


Read the policy of a zone as JSON:

```sh
swarmblockctl zone policy get default
```

Expected output: a JSON object. The values that decide when a block is created are:

| Key | Default | Meaning |
|---|---|---|
| `t_local` | `3` | score that a block needs |
| `k_tiers` | `[{min_clients 0, k 1}, {5, 2}, {20, 3}]` | number of different clients that must report the address (`k`), depending on the number of active clients |
| `k_hysteresis` | `2` | `k` falls back only when the client count drops this far below a tier |
| `window_secs` | `3600` | observations older than this do not count |
| `min_span_secs` | `300` | the first and the last observation of an address must be this far apart |
| `per_client_cap` | `2` | the highest amount one client can add to the score |
| `dedup_bucket_secs`, `max_count_per_bucket` | `300`, `3` | one client counts at most 3 events per address, scenario and 5-minute interval |
| `scenarios` | the eight scenarios of the default package, weight 1 (table in 6.1) | weight and decay of each scenario |
| `trust.initial_trust` | `0.1` | trust of a new client |
| `max_trust` | `0.9` | highest trust a client can reach |
| `new_client_trust_threshold` | `0.3` | at least one client must have this trust |
| `allow_single_client` | `false` | blocks with one client are allowed when `true` (4.3) |

Scenario names must exist in the policy. A signal with a scenario name that the policy does not know is refused.
The scenario names of the default package (chapter 6) and the names in the policy must match; the default policy knows
all eight names of the default package (table in 6.1).

**When is a block created?** The master blocks an address when all four conditions are met:

1. The score of the address is at least `t_local` (3).
2. At least `k` different clients have seen it. `k` is 1 with fewer than 5 active clients, 2 with 5 to 19, and 3 with
   20 or more.
3. The first and the last observation of the address are at least 300 seconds apart.
4. At least one client that reported it has a trust of at least 0.3.

**Zones with fewer than 5 clients.** Automatic blocks of such a zone are never shared with peers or the community: with `k = 1`
one client alone can cause them (ADR-0012). Manual blocks are not limited by `k`: a narrow manual block goes to peers with
`send_enabled` as a single-source decision (ADR-0016), and an admin-wide block is never shared. To share automatic blocks from
a smaller zone, set `k = 2` in the first tier of `k_tiers` (`{"min_clients": 0, "k": 2}`); then two clients must report an
address before it is blocked, also locally. Change the value as in 4.3: read the policy, change it, set it again.

The score is the sum over the clients of `min(events, per_client_cap) × trust`. The events of a client count at most 3
per 5 minutes and scenario, and they decay with the half-life of the scenario. With the default values:

- One client can add at most `2 × 0.9 = 1.8`. **With the default policy, a single client never reaches 3.**
- Two clients with trust 0.9 that both report the address reach `3.6`, and the block is created after 5 minutes of
  observation.
- Clients that start with the initial trust 0.1 add only `0.2` each. Their trust rises only slowly through
  confirmations. A new zone therefore does not block for a long time, unless you approve the clients with a higher
  starting trust.

Set the starting trust of each client when you approve it (4.4), for example `--trust 0.9`.

### 4.3 One client: `allow_single_client`

A zone with one client blocks only when the policy allows it. The policy check rejects `allow_single_client: true`
unless one client can reach `t_local` alone: `max_trust × per_client_cap` must be at least `t_local`. With the default cap
2, the check fails with the message `max_trust * per_client_cap (1.8) must reach t_local (3)`.

Change the policy in three steps: read it, change two keys, set it. The sed commands change the default values to the
values for one client:

```sh
swarmblockctl zone policy get default > policy.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' policy.json > policy-single.json
swarmblockctl zone policy set default policy-single.json
```

Expected output: `policy of zone 'default' set` (after you confirm the question with `y`, or pass `--yes`). With cap 4, one
client can reach `0.9 × 4 = 3.6`. The address must still be observed for 5 minutes (condition 3), so one client needs at
least two bursts of events that are 5 minutes apart. Chapter 7 does exactly that.

Keep the one-client policy only while you have one client. Restore the default policy as soon as the second client is
approved: `swarmblockctl zone policy set default policy.json` with the original file.

Check that the policy is saved:

```sh
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap)"'
```

Expected output: the two lines with the values you set.

### 4.4 Enrollment token and approval


A client needs a one-time token to register. An operator creates it for a zone. The zone must exist first (4.1).

```sh
swarmblockctl token create --zone default --kind client --ttl 1h
```

Expected output: one line `token is valid once; transfer it to the host out-of-band`, then one line that starts with
`swbe1.`. Copy only the line `swbe1.`. Use `--kind bouncer` for a remote bouncer (chapter 9). `--ttl` is at most seven
days (`15m`, `1h`, `7d`).

- The token is valid once, and until its time runs out.
- The token contains the `enroll_public_endpoint` of the master, the zone and the kind. Clients check the server
  certificate against the host of this endpoint.
- Transfer it outside the system: secure copy, password manager or encrypted message. Never in a ticket or a chat.
- Store it on the client in a file with mode 0600, and delete it after enrollment ([CLIENT.md](CLIENT.md), section
  "Enrollment").

A client that registers is **pending** until an operator approves it. The approval is the decision to trust the client:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: the list shows the client with `STATUS pending`. After the approval, the command prints `client '<id>'
approved` with the counts of blocks. `--trust` is an admin action; the value must be above 0 and at most `max_trust`
(0.9 by default). Without `--trust`, the client starts with the `initial_trust` of the zone (0.1).

The client ID is the first column of `client list`. The option `--expect-address` refuses the approval if the client
comes from a different address than the one you checked.


---
## 5. Client

The installation and configuration of the client are in [CLIENT.md](CLIENT.md): package repository, `client.toml`,
enrollment, `enforcer.toml`, services, approval, log sources and the key tables. You run the approval with `swarmblockctl`
(section 4.4). Steps 5 to 8 of the [quick start](QUICKSTART.md) show the whole way.

---

## 6. Scenarios

A scenario describes one kind of attack: which log lines show it, which address they name, and how often it must happen.
Clients detect with the scenarios. The master scores the detections with the weights of the zone policy (section 4.2).
Both must use the same names.

The default scenarios are in `scenarios/default.toml` in the repository. Scenarios are delivered as a **signed package**:
the master signs the source with its signing key, and every client checks the signature before it uses the package.
Unsigned or changed packages are refused.

### 6.1 Scenario names and weights of the default policy


The default policy knows all names of the default package. A signal with a scenario name that the policy does not know is
refused (reason `unknown`). The weight and the half-life are shown by `swarmblockctl zone policy get default`:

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

The policy also contains `http-exploit` (weight 2, half-life 7200 s, scope `slash64`) and `ssh-bruteforce` (weight 1,
half-life 3600 s, scope `single`). Chapter 7 uses these two names for its test scenarios.

### 6.2 Write your own scenario


Create a source file with `[[scenario]]` tables. Only these tables are allowed in the source. `version` and `issued_at` are
set by the signing command; a source that contains them is refused. The fields (from `internal/scenario/scenario.go`):

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | `[a-z0-9-]`, unique in the package. **It must be a scenario of the zone policy** (6.1). |
| `description` | yes | short text, up to 256 characters |
| `sources` | yes | the sources of the scenario, for example `file:/var/log/auth.log`, `journald:sshd`, `syslog:<program>`, `docker:<name>`, `k8s:<name>` |
| `patterns` | yes | regular expressions, each anchored with `^` and `$`; the address is in the named group `ip` |
| `ip_field_trust` | yes | `structured` (the address is in a fixed column) or `free_text` |
| `requires_tcp_handshake` | yes | `true` for services that log only after a TCP handshake |
| `protocol` | yes | short protocol name, `[a-z0-9-]` |
| `threshold` | yes | number of events that make a detection, 1 to 10000 |
| `window_secs` | yes | time window for the threshold, 1 to 86400 |
| `severity` | yes | 0 to 10 |
| `transport` | no | `tcp` (default); `udp` is refused |
| `xff`, `distinct_users`, `distinct_paths`, `unambiguous`, `ipv6_scope` | no | see `scenarios/README.md` |

The patterns use the group `ip` only for the address. The reference is `scenarios/README.md`.

### 6.3 Put the package on the clients


The master distributes the package to all clients: `swarmblockctl scenario set` takes a TOML source (6.2), the master
signs it with a new version (the Unix time) and sends it over the stream to the clients. The command asks for
confirmation; `--yes` skips the question. The tool refuses a file that belongs to a different user than the one who runs it.

```sh
cd <repository-path>
swarmblockctl scenario set scenarios/default.toml --yes
swarmblockctl scenario show
```

Expected output: `scenario package version <N> set: 8 scenarios`, then `version: <N>`, `issued:`, and the line `scenarios:`
with the eight names from 6.1.

The panel page "Szenarien" does the same for a TOML source that is pasted or loaded from a file (role admin).

A client without `scenario_package` in `client.toml` takes the package and stores it. Check it on the client
([CLIENT.md](CLIENT.md), section "Scenario package").

### 6.4 Own local package


You need a local package only if a client must work without distribution from the master. The steps: source file (6.2),
signing (master guide, section "Scenario package"), copying to the client (mode 0644 to `/etc/swarmblock/scenarios.pkg`),
and `scenario_package = "/etc/swarmblock/scenarios.pkg"` in `client.toml`.

As long as `scenario_package` is set, the client ignores the packages of the master. To switch back, remove the line and
restart the client. It then takes the package of the master if that is newer than the local one, because a client never
goes back to an older package. If it is older, run `scenario set` again: every upload gets the current time as version.


Signing with the master key happens on the master host. The commands are in the master guide
([MASTER-DOCKER.md](MASTER-DOCKER.md), section "Distribute the scenario package", or [MASTER-SERVICE.md](MASTER-SERVICE.md),
section "Scenario package").

---

## 7. Test attack


This chapter tests the whole path on one client: a log line, the detection, the signal, the scoring, the decision and the
rule in nftables. It uses only a log file that you write yourself. Nobody is attacked.

There are two tests. Test A is an **immediate local block**: the client blocks by itself, and the policy of the master
does not matter. Test B is a **score block**: the master decides, which needs the test policy from 7.3. Do test A first;
it is the smallest check of the enforcer path. The smoke test in `scripts/smoke-inside.sh` does the same as test A.

**The test address.** Take a public IPv4 address that you control or that nobody needs, and that is **not** in the
built-in never-block set. Private, loopback, link-local, CGNAT, multicast, reserved and documentation ranges (for example
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) are never blocked. The list is in `internal/netset/netset.go` (ADR-0016).
In the following commands, `<test-ip>` is this address.

**The order matters.** The daemon reads a log file from the end. Lines that were written before the daemon started are not
evaluated. Always start the daemon first, and then write the attack lines.

### 7.1 Distribute the test scenario (on the workstation)


The test scenario is called `ssh-bruteforce`, which the default policy knows (6.1). Its source has one pattern: a line
`FAILED login from <address>` in the test log file. Create the source on the workstation:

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

Expected output: `scenario package version <N> set: 1 scenarios` and `scenarios: ssh-bruteforce`. The test package replaces the
eight default scenarios on all clients. After the test, restore the default package (7.9).

### 7.2 Test log file and source (on the client host)


```sh
sudo touch /var/log/swarmblock-test.log
sudo chmod 0644 /var/log/swarmblock-test.log
```

Add the file to `[sources]` in `/etc/swarmblock/client.toml`. The journald line from [CLIENT.md](CLIENT.md) may stay:

```toml
[sources]
journald_units = ["ssh.service"]
files = ["/var/log/swarmblock-test.log"]
```

Restart the services in this order and check them:

```sh
sudo systemctl restart swarmblock-enforcer.service
sudo systemctl restart swarmblock-client.service
systemctl is-active swarmblock-enforcer.service swarmblock-client.service
```

Expected output: `active` twice. The daemon logs `master reachable` when it is connected and approved (the approval
follows in 7.4). Until the approval, the daemon reports HTTP `401` from the master; that is expected.

### 7.3 Test policy


The default policy needs a trusted client and five minutes of observation, and it never blocks a single client. The test
policy changes four values. Each change is needed for test B; the same values are used by the end-to-end test of the
master, `internal/e2e/detection_test.go`.

| Key | Default | Test | Reason |
|---|---|---|---|
| `allow_single_client` | `false` | `true` | one client may block |
| `per_client_cap` | `2` | `4` | one client reaches `0.9 × 4 = 3.6`, at least `t_local` (3) |
| `trust.initial_trust` | `0.1` | `0.9` | a new client counts fully |
| `min_span_secs` | `300` | `0` | no five-minute span needed |

First save the default policy, so that you can restore it (7.9). Then create the test policy:

```sh
swarmblockctl zone policy get default > policy-standard.json
sed -e 's/"allow_single_client": false/"allow_single_client": true/' \
    -e 's/"per_client_cap": 2,/"per_client_cap": 4,/' \
    -e 's/"initial_trust": 0.1,/"initial_trust": 0.9,/' \
    -e 's/"min_span_secs": 300,/"min_span_secs": 0,/' policy-standard.json > policy-test.json
swarmblockctl zone policy set default policy-test.json --yes
swarmblockctl zone policy get default | grep -E '"(allow_single_client|per_client_cap|min_span_secs)"'
```

Expected output: `policy of zone 'default' set`, then the three lines with `true`, `4` and `0`. If `zone policy set` answers
with `invalid policy`, read the message: it names the check that failed.

The approval in 7.4 also gives the client trust 0.9, so the test does not depend on `initial_trust`.

### 7.4 Approve the client


The zone and the client come from chapters 4 and 5. The client is still pending. Approve it with trust 0.9:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve <client-id> --zone default --trust 0.9
```

Expected output: `client '<client-id>' approved (blocks: cut 0, lifted 0, kept 0, failed 0)`.

### 7.5 Test A: immediate local block (no policy change)


The client blocks by itself when a scenario is `unambiguous`, its address field is structured, and the source is a local
file with checked permissions. The smoke test uses this path with the name `http-exploit`, which the default policy knows.
The policy plays no role here. Instead, distribute a source with this scenario as in 7.1:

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

Distribute the package with `swarmblockctl scenario set` (7.1), and set `dry_run = false` first (7.6). Then write one line:

```sh
echo "Exploit <test-ip>" | sudo tee -a /var/log/swarmblock-test.log >/dev/null
sleep 20
sudo nft list set inet swarmblock blocklist_v4
```

Expected output: the set with the element `<test-ip>`. This needs `dry_run = false` in `enforcer.toml` (7.6). With a dry run,
the address is in the list, but no rule is written. Test A checks that the enforcer really writes a rule. For test B,
distribute the package from 7.1 again before you continue.

### 7.6 Enforcer in dry run, then not


The enforcer writes rules only when `dry_run` is `false`. Leave `dry_run = true` for the first look at the decisions
(test B). For test A and the final check, set it to `false`:

```sh
sudo sed -i 's/^dry_run = true/dry_run = false/' /etc/swarmblock/enforcer.toml
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Check the table after the restart and the next line:

```sh
sudo nft list ruleset | grep -n "blocklist_v4"
```

Expected output: at least one line with `blocklist_v4` in the table `swarmblock`. If the set is empty, check the alarms (8.2)
and the log of the enforcer: `journalctl -u swarmblock-enforcer.service -n 30 --no-pager`.

### 7.7 Test B: score block


Use the test policy (7.3) and the approved client (7.4). The score block needs the events of two bursts in two different
five-minute intervals, because one client counts at most 3 events per interval and address (4.2). Send the first burst,
wait more than five minutes, and send the second:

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

Expected output: one line with the target `<test-ip>`, the action `block`, the source `local` and a score of at least 3.
If there is no line, read the messages of chapter 12 in this order: the lines are in the file, the daemon is connected
(`master reachable`), the policy is the test policy (`zone policy get`), the client is approved with trust 0.9
(`client list`), and the scenario package contains `ssh-bruteforce`.

The decision is also in the list of the client. With `dry_run = false` (7.6), the rule appears in
`nft list set inet swarmblock blocklist_v4`.

### 7.8 Result


- Test A passes when `<test-ip>` is in `blocklist_v4` after a line.
- Test B passes when `decision list` shows the block, and with `dry_run = false` the rule is in nftables.

Both tests use only `<test-ip>`; the decisions expire after their lifetime (one hour at first).

### 7.9 Clean up


Remove the test block, restore the policy and the package, and remove the test source. Each step is one command:

```sh
swarmblockctl decision list --zone default
swarmblockctl decision remove <decision-id> --zone default --yes
swarmblockctl zone policy set default policy-standard.json --yes
```

Take the decision ID from the first column. `policy-standard.json` is the file you saved in 7.3.

On the client: set `dry_run = true` again if you do not want blocks yet, remove the line `files = ["/var/log/swarmblock-test.log"]`
from `[sources]` in `client.toml`, distribute the default package again (6.3), and delete the test files:

```sh
sudo sed -i 's/^dry_run = false/dry_run = true/' /etc/swarmblock/enforcer.toml
sudo rm -f /var/log/swarmblock-test.log
sudo systemctl restart swarmblock-enforcer.service swarmblock-client.service
```

Remove the test source on the workstation: `rm -f ~/test-scenario.toml`.


---
## 8. Operation

### 8.1 Status


| Question | Command | Where |
|---|---|---|
| Which clients exist, their state, trust, address, alarm | `swarmblockctl client list --zone default` | master |
| One client with the last report of its enforcer | `swarmblockctl client show <client-id> --zone default` | master |
| Counters and rates of a zone | `swarmblockctl stats --zone default` | master |
| Active blocks | `swarmblockctl decision list --zone default` | master |
| State of the enforcer of a client | `sudo -u swarmblock /usr/bin/swarmblock-client status -config /etc/swarmblock/client.toml` | client |
| Services | `systemctl is-active swarmblock-client.service swarmblock-enforcer.service` | client |

`client list` shows `STATUS` (`pending`, `approved`, `suspended`), `TRUST`, `DRY-RUN`, `LAST-SEEN`, `ADDR`, `ALARM` (the open
alarm of the client) and `COVERING` (the number of blocks that cover it).

### 8.2 Alarms


The master raises an alarm when something needs an operator. Each alarm is in the audit log with the action
`alarm.<name>`. Read them with `swarmblockctl audit --limit 50`. The table names each alarm name that the code raises, with
the first action to take.

| Alarm | Meaning | First action |
|---|---|---|
| `enforcer_unreachable` | the enforcer of a client does not answer the daemon | check `swarmblock-enforcer.service` and the socket `/run/swarmblock/enforcer.sock` on the client |
| `enforcer_report_invalid` | reports of the enforcer are discarded because they cannot be verified | check that `/etc/swarmblock/master.pub` belongs to this master (otherwise enroll again), and the clocks |
| `enforcer_awaiting_control` | the enforcer has not yet received its first control frame | check the connection of the daemon to the master (`journalctl -u swarmblock-client.service`) |
| `enforcer_list_expired` | the enforcer has no valid block list | the daemon receives no lists: check the connection, the network, the clock |
| `dry_run_unrequested` | the enforcer runs in dry run, the master did not ask for it | set `dry_run = false` in `enforcer.toml` and restart the enforcer, or confirm the dry run in the zone (8.3) |
| `enforcer_rejected` | the enforcer rejected entries of a list | check the limits (`[limits]`) and the backend; read the log of the enforcer |
| `enforcer_sync_errors` | the enforcer had errors when it wrote the rules | read `journalctl -u swarmblock-enforcer.service`; usually an nft tool is missing or there is a kernel error |
| `scenario_version_stale` | the client uses another scenario version than the master | copy the current package to the client (6.3) and restart the daemon |
| `signal_own_client` | signals name addresses of your own active clients | a client sees an attack from a client address; check the `allowlist` and NAT (section 8.4) |
| `snapshot_truncated` | the list exceeds the limits; the blocks with the lowest score are missing | reduce the blocks (let them expire or remove decisions) or raise `max_set_entries` on the enforcer |
| `allowlist_over_cap` | the allowlist exceeds the transfer limit and is shortened | shorten the allowlist; combine networks |
| `client_address_changed` | a client comes from another address; its blocks stay until an operator confirms | confirm the new address: `client protect-address <id> --zone default --address <ip>` |
| `peer_address_changed` | the host name of a peer points to new addresses; they protect only against new blocks | ask the peer; to confirm, set the endpoint again: `peer update <id> --endpoint <host:port>` |
| `peer_addresses_too_many` | the host name of a peer points to more than 16 addresses; the answer is ignored | check the name with the peer, or use a fixed address |
| `admin_wide_block_kept` | an administrative wide block cannot be shortened to the allowlists and stays | check the block: `decision list`, then remove or narrow it |
| `adjustment_failed` | a daily job could not adjust the blocks | read the audit log for the failed target |
| `known_service_pending` | a list of known services has changed and waits for confirmation | check and confirm (8.4) |
| `known_service_refused` | a list of known services was refused | check the URL and the content of the vendor list; correct the source |
| `known_service_failed` | a list of known services could not be loaded | check the URL, DNS and TLS from the master host |

### 8.3 Dry run


The dry run calculates everything, but writes no rule. Use it in the introduction phase. There are four switches, from the
widest to the narrowest:

| Switch | Command or key | Effect |
|---|---|---|
| Master | `swarmblockctl master dry-run on --until 24h` (admin) | the master tells all enforcers to run in dry run |
| Zone | `swarmblockctl zone dry-run default on --until 24h` (admin) | all clients of the zone |
| Client | `swarmblockctl client dry-run <client-id> on --zone default` (admin) | one client |
| Enforcer | `dry_run = true` in `enforcer.toml` | local; the enforcer keeps the list, but writes no rule |

`--until` applies only to `on`. Without it, the switch stays on until you switch it off. Check the state with
`swarmblockctl zone list` (column `DRY-RUN`) and `swarmblockctl client list --zone default` (column `DRY-RUN`). The alarm
`dry_run_unrequested` (8.2) tells you about a client in dry run that the master did not ask for.

### 8.4 Allowlists and known services


An allowlist entry is never blocked by the detection. It is a network in CIDR notation per line (a single address as `/32`
or `/128`); `#` starts a comment. The master refuses an address without a prefix (422).

```sh
cat > allow-zone.txt <<'TXT'
# monitoring host
<network>   # the network that should stay, for example 192.0.2.0/24
TXT
swarmblockctl allowlist set allow-zone.txt --zone default --reason "monitoring network"
swarmblockctl allowlist get --zone default
```

Expected output of the first command: `allowlist of zone default set: 1 entries`, and possibly the blocks that were
adjusted. The global allowlist (for every zone) uses the same commands without `--zone`, and needs the admin role. `-` reads
from standard input.

Known services are networks of a vendor (for example of a search engine). They come from the keys `[[known_services]]`
(chapter 11). The master loads the lists over HTTPS. A new or changed list waits as `known_service_pending` until an admin
confirms it:

```sh
swarmblockctl known-service list
swarmblockctl known-service confirm <name> --hash <hash>
```

The `<hash>` is the fingerprint that `known-service list --json` shows for the pending state. The confirmation applies to
the state that you checked; a different state is refused.

### 8.5 Address changes and protection


A client that comes from another address raises `client_address_changed`. Its blocks stay in force until you confirm the
new address. Confirm it with the address that you checked:

```sh
swarmblockctl client protect-address <client-id> --zone default --address <new-address>
```

`--address` must be the address that the client has now. A different one is refused. `client show` shows both addresses.

### 8.6 Suspend and unsuspend a client


Suspending pauses a client; its status becomes `suspended`.

```sh
swarmblockctl client suspend <client-id> --zone default
swarmblockctl client unsuspend <client-id> --zone default
```

`unsuspend` does not approve the client again: it changes to `pending`. Approve it again (4.4). To remove a client for good:
`swarmblockctl client remove <client-id> --zone default --yes`.

### 8.7 Manual blocks


Block or allow an address by hand. The text of `--reason` goes into the audit log. A wide block (a network, not one
address) needs a reason and is limited by `max_wide_blocks` and `max_admin_wide_ttl`.

```sh
swarmblockctl decision block <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision allow <test-ip> --zone default --ttl 1h --reason "manual test"
swarmblockctl decision remove <decision-id> --zone default --yes
```

### 8.8 Metrics


`metrics_listen` serves Prometheus text on `GET /metrics`, plain HTTP, by default on loopback. Outside loopback, set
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

The metric names start with `swarmblock_`, for example `swarmblock_enforcer_alarms_total` (counter by alarm name, appears
after the first alarm).

### 8.9 Keys and certificates


| Item | Lifetime | Renewal |
|---|---|---|
| Master CA | 10 years | none; a new CA means that every client enrolls again |
| Master server certificate for clients and enrollment | 1 year | automatic when a third of the lifetime is left |
| Client and bouncer certificates | `cert_validity`, 7 days by default | automatic; the client renews when `renew_remaining_fraction` (default one third) of the lifetime is left |
| Signed block lists | `list_validity`, 1 hour by default | renewed continuously by the master |
| Admin certificate (HTTPS) | your choice | you; set `admin_cert_file` and `admin_key_file` again |
| Keystore passphrase | does not expire | no command to change it in this version |

The master renews the master server certificate itself. For the client certificate, the enforcer status (8.1) shows the state
of the connection.


---

## 9. Bouncer

The remote bouncer takes over the block list of the master and applies it outside the client hosts: to a Cloudflare list,
to AWS WAF IP sets, to an OPNsense alias, to reverse proxies that fetch the list over HTTPS, and to bouncer agents on FreeBSD
(pf) and Windows (Windows Firewall). It is a separate binary, `swarmblock-bouncer`. It registers with the master like a
client, with a token of the kind `bouncer`.

In this version the bouncer has no package. Build the binary in the Go container and install it:

```sh
cd <repository-path>
docker run --rm -v "$PWD":/work -w /work -e CGO_ENABLED=0 golang:1.27.5-trixie \
  go build -trimpath -ldflags="-s -w" -o dist/bin/ ./cmd/swarmblock-bouncer
sudo install -m 0755 dist/bin/swarmblock-bouncer /usr/bin/swarmblock-bouncer
/usr/bin/swarmblock-bouncer; echo "exit=$?"
```

Expected output: the line `swarmblock-bouncer: usage: swarmblock-bouncer <command> [flags]` and then `exit=1`.

The user `swarmblock-bouncer` and the directory `/var/lib/swarmblock-bouncer` come from the files
`packaging/sysusers.d/swarmblock.conf` and `packaging/tmpfiles.d/swarmblock.conf` (guide of the master or of the client). The
examples of the bouncer are in `packaging/examples/bouncer.toml` and `packaging/examples/bouncer-agent.toml`.

### 9.1 Enroll the bouncer


Create on the master a token of the kind `bouncer` (4.4). Then write it into a file that only root can read on the bouncer
host, and enroll as the service user:

```sh
sudo install -m 0600 /dev/null /etc/swarmblock/enroll.token
# paste the line with swbe1. into the file, then:
sudo -u swarmblock-bouncer /usr/bin/swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file /etc/swarmblock/enroll.token
sudo rm -f /etc/swarmblock/enroll.token
```

Expected output: one line that names the zone (the exact text is not checked yet). An administrator approves the bouncer like a
client (4.4). The approval is `swarmblockctl client approve <bouncer-id> --zone default`. Without `--trust`, the bouncer gets
no trust value; bouncers have no trust (the API refuses `--trust` for a bouncer).

Enrollment is not tested in this guide. The bouncer enrolls as a service user, which cannot install the master key file
itself. If the output of the enrollment asks you to install `master.pub`, do it as root with `install -m 0644`.

### 9.2 `bouncer.toml`


Keys and defaults come from `internal/bouncer/config.go`. The example `packaging/examples/bouncer.toml` shows all targets.
A minimal file for one target:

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

Replace the placeholders. `never_block` names your own addresses that the bouncer never blocks (admin networks, your own
outgoing addresses); the built-in never-block set from 4.2 always applies. Start with `dry_run = true`; the bouncer then
blocks nothing new, but removals continue.

| Key | Default | Meaning |
|---|---|---|
| `state_dir` | none, required | state and rollback protection of the bouncer. |
| `dry_run` | `false` | no new blocks; removals continue. |
| `allowlist` | empty | CIDR prefixes that are never blocked. |
| `never_block` | empty | addresses that are never blocked (admin networks, outgoing). |
| `sync_interval_secs` | `30` | interval of the sync with the targets. |
| `max_parts` | `1000` | partial prefixes from the splitting, in total. |
| `max_wide_blocks` | `4` | administrative wide blocks that the bouncer enforces. |
| `[master] url`, `addr` | none, required | as for the client ([CLIENT.md](CLIENT.md)). |
| `[master] heartbeat_interval_secs` | `15` | heartbeat to the master. |
| `[master] reconnect_min_secs`, `reconnect_max_secs` | `1`, `60` | waiting time. |
| `[master] renew_remaining_fraction` | `0.3333` | point in time of the certificate renewal. |
| `[[targets]]` | none | one block per target; see 9.3. |
| `[pull]` | off | pull endpoint for reverse proxies (9.4). |
| `[agent_pull]` | off | endpoint for bouncer agents (9.5). |
| `[metrics] listen` | off | metrics of the bouncer (in the example on loopback, plain HTTP: `127.0.0.1:9199`). |

### 9.3 Targets


Each table `[[targets]]` writes the list to an external system. `name` must be unique.

**Cloudflare** (`type = "cloudflare"`): the account ID, the list ID and a file with an API token (mode 0600). Keys: `account_id`,
`list_id`, `api_token_file`, `max_entries` (default 10000).

**AWS WAF** (`type = "aws_waf"`): region, scope, the IPv4 and IPv6 IP sets and a file with credentials (mode 0600). Keys:
`region`, `scope`, `ipset_v4 = { name = "...", id = "..." }`, `ipset_v6 = { ... }`, `credentials_file`, `take_ownership`,
`max_entries` (default 10000). The IP sets are replaced as a whole. If they contain entries that this bouncer did not write,
the target stops until you confirm with `take_ownership = true`.

**OPNsense** (`type = "opnsense"`): base URL, the alias name and a credentials file. Keys: `base_url`, `alias`,
`api_credentials_file`, `ca_file`, `max_entries` (default 50000).

These targets call external services. They are not tested in this guide, because the external services are not part of the
test environment. Test first with `dry_run = true`, and check the list in the console of the target.

### 9.4 Pull endpoint for reverse proxies


The table `[pull]` delivers the list over HTTPS to consumers that fetch it, for example nginx, Traefik or curl. Each consumer
has a bearer token. The endpoints are `GET /v1/blocklist.txt` (text list), `GET /v1/snapshot` and `GET /v1/deltas`.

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
CA. The key exchange is only X25519MLKEM768, so the consumer must support it. Check with a current `curl` on a host that is
in `allowed_networks`.

Manage the tokens on the bouncer host:

```sh
swarmblock-bouncer pull-token create --config /etc/swarmblock/bouncer.toml --name proxy-1 --networks 10.0.0.0/8 --ttl 720h
swarmblock-bouncer pull-token list --config /etc/swarmblock/bouncer.toml
swarmblock-bouncer pull-token revoke --config /etc/swarmblock/bouncer.toml <token-id>
```

`create` prints the token once. Expected output of `list`: the names and the expiry date, without the secret. The consumer
sends `Authorization: Bearer <token>`. Without a valid token, the endpoint answers with `401` and the header
`WWW-Authenticate: Bearer realm="swarmblock"`.

### 9.5 Bouncer agents (FreeBSD and Windows)


An agent is a small process on the host that applies the list with the firewall of the host. The bouncer serves agents under
`[agent_pull]`: `listen` (mutual TLS, snapshot, deltas and renewal), `enroll_listen` (TLS without client certificate, only for
enrollment), a passphrase file of the CA (at least 16 characters), `server_names`, `endpoint` (written into the tokens) and
the allowed networks.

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

On the bouncer host, create a one-time token for each agent, valid for one hour by default:

```sh
swarmblock-bouncer agent-token --config /etc/swarmblock/bouncer.toml --name web-1 --ttl 1h
```

On the agent host, the agent has three commands, with its own configuration file (`packaging/examples/bouncer-agent.toml`):

```sh
swarmblock-bouncer agent enroll --config /usr/local/etc/swarmblock/agent.toml --token-file <token-file>
swarmblock-bouncer agent fetch --config /usr/local/etc/swarmblock/agent.toml
swarmblock-bouncer agent apply --config /usr/local/etc/swarmblock/agent.toml
```

`fetch` gets the list from the bouncer and checks the signature of the master with `master_public_key_file`. `apply` writes
the rules through the backend. The two processes run separately (the unit files `swarmblock-bouncer-agent-fetch.service` and
`swarmblock-bouncer-agent-apply.service` for Linux hosts). Backends in the example:

- `type = "pf"` on FreeBSD: a pf table (`table = "swarmblock"`) with the path of `pfctl`.
- `type = "windows_firewall"` on Windows: the path of PowerShell and the directions (`directions = ["inbound"]`). The example
  notes that the separation of privileges is not yet available on Windows: the apply process runs with the rights that the
  host gives it.

The configuration values of the agent are in `internal/bouncer/agent/config.go`. A FreeBSD service script is not part of the
repository. The agent and its backends are checked by the tests of the repository, not on the hosts. Check the table after
the first apply (for pf: `pfctl -t swarmblock -T show`; for Windows: list the firewall rules that the agent manages).


---
## 10. Peering, community master, access master

This chapter connects masters with each other. A peer is another master that exchanges block decisions with yours over
mutual TLS. A community master creates a block only when several independent operators report the same target. An access
master serves small masters that have no operator of their own, and lets them join a community through it. Chapters 1 to 9
come first: this chapter uses the admin API, `swarmblockctl` and a zone.

Commands that run on the master (export an offer, change the master configuration, restart) are in the master guide, in the
section "Run commands on the master". The steps here say only what to do.

- 10.1 connects two peers (a),
- 10.2 sets up a community master with sub-masters and canaries (b),
- 10.3 sets up an access master with its portal (c); the OIDC sign-in is in 10.4, lifting blocks is in 10.5,
- 10.6 joins a community with a small master through an access master (d).

Each master in this chapter has its own CA and its own keys. Do not copy `data_dir` or the key store from one master to
another.


### 10.1 Two peers

Both masters (A and B) need a unique `master_id`, an `operator_id` and, if peers should reach them, a peer listener. The
peer port (default `7445`) must be reachable from the other master. Example for master A (B is set up the same way with its
own values):

```toml
operator_id = "operator-a"
server_names = ["master-a.example.org"]
enroll_public_endpoint = "master-a.example.org:7444"
peer_listen = "0.0.0.0:7445"
peer_endpoint = "master-a.example.org:7445"
```

- `peer_listen`: address of the federation listener with mutual TLS. Empty: the master does not listen for peers.
- `peer_endpoint`: `host:port` under which peers reach this listener. It goes into the peer offer. Empty: peers must connect
  to this master.
- `operator_id`: the operator of this master. Masters of the same operator count as one vote (see the notes).
- `server_names`: the first entry is the TLS server name in the peer offer; the other side checks the certificate against it.

Add the keys of this example to the `master.toml` of the master (master guide); keep its `master_id` and `data_dir`. A key
that already exists is changed, not entered a second time, because TOML refuses duplicate keys.

Restart the master after the change. The commands are in the master guide, section "Run commands on the master".

1. **Export the offer on each side.** The offer is public. The command `peer export --out <file>` runs on the master; how
   you start it is in the master guide, section "Run commands on the master". Export to `offer-a.json`. The file contains a
   signed JSON envelope. Give it to the operator of the other master (for example by file transfer), and then remove the copy
   from `/tmp`.

2. **Import on the other side and compare the fingerprints out of band.** `peer add` first shows the CA fingerprint and the
   master key ID of the offer, and asks for `yes`. Compare both values by phone, Signal or in person with the operator of the
   offering master. This comparison is the only authenticity check of the peering relationship.
   ```sh
   swarmblockctl peer add offer-a.json \
     --role peer \
     --send-enabled true --receive-mode observe \
     --operator-id operator-a \
     --accept-policy accept.json --forward-policy forward.json
   ```
   Expected output: the preview lines `ca fingerprint: ...` and `master key id: ...`, then the question
   `Type yes to import:`. Type `yes` only if both values match. A script can pass `--fingerprint <ca>:<key-id>` instead; the
   command refuses an offer whose values differ.

   The import defaults are restrictive: role `peer`, trust level `observer` with trust value `0`, receive mode `none`,
   sending off. The options above open the peer step by step. `--trust-level` takes `untrusted`, `observer`, `trusted` or
   `core`; `--trust-score` takes a number. `--disabled` imports the peer without activating it. A new peer has trust value
   `0` unless you set `--trust-score`; until the value is above `0`, its blocks count for nothing.

   `accept.json` sets which decisions of the peer are adopted. Everything that is not allowed is refused: without `scenarios`
   no decision is adopted, without `target_zones` nothing flows in.
   An accept policy with `max_ttl_secs` below `14400` refuses the decisions of an access master, because they live four hours (10.3).
   ```json
   {
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400,
     "min_score": 0,
     "min_trust_level": "observer",
     "target_zones": ["default"]
   }
   ```
   `forward.json` sets which decisions of this master go to the peer. `only_local` is `true` by default: only your own
   decisions are sent.
   ```json
   {
     "only_local": true,
     "scenarios": ["ssh-failed-password"],
     "max_ttl_secs": 86400
   }
   ```
   The scenario names are those from `scenarios/default.toml` or from your own scenario package. Manual blocks have no
   scenario; they are checked under the pseudo scenario `manual`. They are accepted only if `accept.json` names `manual`, and
   forwarded only if `forward.json` names `manual` or has no list `scenarios`.

   Optional: `--rate-limits <file>`, a JSON object with the keys `messages_per_minute`, `message_burst`, `verify_per_minute`
   and `verify_burst`. Unknown keys are refused. Without the option, the defaults apply.

   The same import is possible through the REST API (`POST /api/v1/peers/preview`, then `POST /api/v1/peers`) and on the panel
   page **Peers**.

3. **Check the peer.**
   ```sh
   swarmblockctl peer list
   swarmblockctl peer show master-b
   ```
   The peer ID is the `master_id` of the other master. `peer show` shows the connection state, the role, the receive mode, the
   trust and the policies.

4. **Open the receiving after observation.** `observe` only stores what the peer sends, for display. When the decisions look
   right over some time, switch to `apply`:
   ```sh
   swarmblockctl peer update master-b --receive-mode apply
   ```

Operating a peer:

```sh
swarmblockctl peer disable master-b             # disables the peer and closes its streams
swarmblockctl peer enable master-b
swarmblockctl peer withdraw master-b            # emergency brake: takes back all decisions adopted from the peer
swarmblockctl peer remove master-b              # removes the peer; its key goes onto the revocation list
swarmblockctl peer remove master-b --keep-key   # removes the peer, its key stays valid (importing again is possible)
```

`peer remove` and `peer withdraw` ask for confirmation, unless you pass `--yes`. `peer update` also changes `--endpoint` (the
address this master connects to) and `--tls-server-name` (the name it checks).

`peer disable` and `peer remove` withdraw every decision that the peer delivered, and also those that it created or
relayed and that came through another peer. When the peer is enabled again, such relayed blocks come back only with
their next delivery. Community decisions are the exception: they are withdrawn only if the peer itself delivered them.
The blocks that the peer itself delivers come back by themselves within 80 seconds at most after it is enabled again.
The same holds after a change to `--receive-mode apply`: the blocks of the peer that were only observed are withdrawn and
come back as enforced blocks. The same holds when, for an enabled peer with a receive mode other than `none`, the trust
score or the trust level goes up or the accept policy changes: what was refused or counted with less weight before comes
back within 80 seconds at most. A master takes at most 100 new blocks per hour from one peer. What goes beyond that is
refused and shows up as `source_limit` in `peer show`.

Notes:

- **Who connects.** If both masters have a `peer_endpoint`, the master with the lexicographically smaller `master_id` connects
  to the other. A master without `peer_endpoint` connects to every peer that has an endpoint; this is how sub-masters work
  that cannot be reached from outside (see 10.2). Both sides must import each other.
- **Receive modes.** `apply` adopts the decisions that reach the quorum, `observe` only stores them, `none` discards them.
  Start with `observe`.
- **Quorum of the zone.** A decision of a peer becomes a block only if the policy section `peer` of the zone is met:
  `k_peer` votes that are not single sources (default 2), with a sum of weights of at least `t_peer` (default 1.0). Set this in
  the zone policy with `PUT /api/v1/zones/{zone}/policy` or in the policy editor of the panel. A single source adds weight,
  but never counts alone.
- **`operator_id`.** Votes of masters with the same operator count as one vote.
- **Trust.** The levels `untrusted`, `observer`, `trusted` and `core` are set at import or with `peer update`; the trust value
  is set with `--trust-score`. The section `trust` of the zone policy defines how the trust of a peer changes later
  (`gain_per_confirmation`, `penalty` and others).
- **Roles.** `peer` is an ordinary master. `upstream_community` is the community master of a sub-master (10.2 and 10.6).
  `downstream_submaster` is a sub-master of a community master; only this role may be a canary.
- **Manual blocks.** A narrow manual block (not admin-wide) is passed on to peers with `send_enabled` as a single source.
  There it only supports: it adds at most `single_source_weight` to the reports of others and never blocks an address alone,
  also with `k_peer = 1`. To block an address on every master, set the block on every master.
  Admin-wide blocks never leave the master. When a shared block is removed, the revocation goes to the peers.
- **Review of confirmed community decisions.** A community decision whose contradictions dispute it after confirmation is
  shown in `GET /api/v1/community` with `review_needed: true`. It stays active until an administrator withdraws it with
  `POST /api/v1/community/decisions/{id}/withdraw`, with an optional JSON field `reason` of at most 256 characters. The ID is
  the `observe_id` or `block_id` of the decision from `GET /api/v1/community`. The answer is 204 on success, 404 for an unknown
  or expired decision, 409 if it is already withdrawn, and 403 for a user without the admin role. No contributor loses trust in
  this case.

### 10.2 Community master with sub-masters and canaries


A community master collects block decisions of its sub-masters (role `downstream_submaster`). It creates a community decision
only when several independent operators report the same target. The decision first goes to a canary sub-master as an
**observe** version. After the canary period it is distributed as a **block** version to all sub-masters. A sub-master
stores the community master as `upstream_community`; whether a community block acts alone is decided by its own zone
policy (step 5).

**Before at least `k` independent operators** (different `operator_id` values) report, no community decision is created.
A single operator can never form a quorum.

1. **Prerequisites**
   - Its own master for the community master, with its own `init` (own CA and own keys).
   - `peer_listen` and `peer_endpoint`, reachable from the sub-masters that have a listener (see 10.1; a sub-master without an
     endpoint is covered in step 4).
   - One `operator_id` per participating operator. There is no ASN weighting; the operator is the only criterion of
     independence.

2. **Enable `[community]` on the community master.** Only `enabled = true` is needed; the other keys have their default
   values. The section is checked when the master starts.

   ```toml
   [community]
   enabled = true
   k = 3                              # independent operators per scenario (default 3, minimum 2)
   t = 1.0                            # sum of the vote weights per scenario (default 1.0)
   max_weight_per_vote = 0.6          # upper limit of one vote, must be below t (default 0.6)
   window = "1h"                      # time in which contributions count together (default "1h")
   canary_period = "15m"              # observation time before release, at least "10m" (default "15m")
   canary_required = true             # release only when a canary sub-master has confirmed the observe version (default true)
   k_dispute = 3                      # disputing operators, 2 <= k_dispute <= k (default 3)
   t_dispute = 0.8                    # sum of the dispute weights, must be above max_weight_per_vote (default 0.8)
   max_new_per_hour = 200             # new community decisions per hour (default 200)
   max_new_per_operator_per_hour = 50 # new decisions per operator and hour (default 50)
   max_covered_addresses = 20000      # covered address units of active decisions (default 20000)
   ```

   Further keys with default values: `single_source_weight` (`0.1`, the highest weight of a single-source vote),
   `max_per_sender` and `max_per_voter` (`1000`), `max_candidates` and `max_decisions` (`10000`), `max_ttl` (`"24h"`),
   `dispute_pause` (`"30m"`), `dispute_pause_max` (`"24h"`), `dispute_min_trust` (`0.2`), `dispute_max_per_hour`
   (`10`), `withdraw_cooldown` (`"24h"`), `decision_retention` (`"7d"`), `penalize_contributors_on_withdraw` (`true`),
   `trust_penalty` (`0.1`) and `trust_penalty_interval` (`"10m"`).

   The master does not start if `k < 2`, `k_dispute < 2` or `k_dispute > k`, `max_weight_per_vote >= t`,
   `t_dispute <= max_weight_per_vote`, `canary_period < 10m` or `dispute_pause_max < dispute_pause` applies.

   A community never decides about a protected target. Protected are the built-in never-block networks, the admin networks,
   the own addresses of this master, the addresses of its peers, the global allowlist (`PUT /api/v1/allowlist/global`) and the
   known services with `scope = "community"`. Search engines, CDNs, root servers and large resolvers are not built in: enter
   them in one of these lists. A known service is created in `master.toml` and managed as in section 8.4:

   ```toml
   [[known_services]]
   name = "search-crawler"
   scope = "community"                          # protects only the community master; not adopted into the zone allowlists
   urls = ["https://vendor.example.org/networks.json"]
   ```

   `urls` must be HTTPS.

3. **Exchange offers and import the sub-masters.** Compare the fingerprints out of band, as in 10.1.

   - Export the offer of the community master (offline, as in 10.1): on the community master
     `peer export --out offer-community.json` (master guide, section "Run commands on the master").
   - On the community master, import each sub-master with the role `downstream_submaster`, its own `operator_id` and sending
     enabled. The community counts the contribution of a sub-master only if its receive mode is `apply`; contributions of a
     sub-master with `observe` or `none` do not count. Set `apply` once the sub-master is trusted:
     ```sh
     swarmblockctl peer add offer-submaster-a1.json \
       --role downstream_submaster --operator-id operator-a \
       --trust-score 0.5 \
       --send-enabled true --receive-mode apply
     ```
     `--trust-score` is the vote weight of the sub-master, limited to `max_weight_per_vote`. A sub-master with trust 0
     contributes nothing.
   - Set `--canary true` on at least one sub-master (only the role `downstream_submaster` accepts this). A sub-master that
     becomes a canary later gets it with `swarmblockctl peer update submaster-a1 --canary true`.
   - On each sub-master, import the community master with the role `upstream_community`. Its decisions go up with
     `--send-enabled true`; the receive mode starts with `observe`:
     ```sh
     swarmblockctl peer add offer-community.json \
       --role upstream_community \
       --send-enabled true --receive-mode observe \
       --accept-policy accept-community.json
     ```
     Community versions are adopted under the accept policy of this peer, as for every peer decision (same format as
     `accept.json` in 10.1). Without `--accept-policy`, nothing is adopted. After the observation period, switch to `apply`:
     `swarmblockctl peer update community-c --receive-mode apply`.

4. **Sub-masters that only connect outward.** A sub-master that cannot be reached from outside sets neither `peer_listen` nor
   `peer_endpoint`. It connects to the community master itself and receives the community versions over its own connection
   (polling or push). The community master does not need to reach it. Its `master.toml` needs only its own `master_id`,
   `operator_id` and the other settings from the master guide. When you import it on the community master, the sub-master has
   no endpoint; the community master then waits until the sub-master connects.

5. **Community blocks on a sub-master.** On a sub-master, the zone policy decides whether a community block acts alone. Its
   section `peer` needs `"community_counts_as_quorum": true` (default `false`), and the trust of the community peer must reach
   `t_peer` (default `1.0`). Raise the trust only if the zone should accept community blocks alone:
   ```sh
   swarmblockctl peer update community-c --trust-score 1.0
   ```
   A community block acts alone only if all of these conditions are met:
   - the sender has the role `upstream_community` and is the origin of the block (no forwarding, no hops);
   - the decision is a block, not an observe version, and it is not a single source;
   - the trust of the community peer reaches `t_peer`.

   Otherwise the block is one vote in the normal peer quorum of the zone, so a community peer with a low value never acts
   alone. The accept policy, `min_score`, the allowlists and the never-block set still apply. The audit entry
   `decision.adopt` of the sub-master names the reason in the field `quorum`: `peer_quorum` or `community_counts_as_quorum`.

6. **How the consensus decides.** These are the rules of the community master:
   - **Quorum per scenario.** A scenario counts as confirmed when at least `k` independent operators report it and the sum of
     their vote weights reaches `t`. Votes for other scenarios neither help nor disturb this quorum. Votes that share one
     identity (one operator or one master) count once.
   - **Disagreement.** If the votes reach `k` and `t` in total, but no single scenario is confirmed, the result is
     `scenario_disagreement`. No decision is created; the candidates stay open until they expire or more votes arrive.
   - **Median.** Score and lifetime of a block are the median of the independent operators. With two operators the lower
     value counts. Recommendation: `k >= 3`, so that one operator cannot set the values alone.
   - **Lifetime.** A report whose remaining lifetime is not longer than the canary period is refused (`expired`). A vote whose
     remaining lifetime has fallen to the canary period no longer counts. With `canary_required = false`, the limit is one
     second. Keep `canary_period` below the shortest block of the participants (`ttl_base_secs` of their zone policy,
     default 1 hour): a report whose remaining lifetime is not longer than the canary period is refused as expired.
   - **Limits.** An operator at its own hourly limit (`max_new_per_operator_per_hour`) is skipped only for this target; the other
     operators keep their candidates. A global limit (`max_new_per_hour`, `max_covered_addresses`) refuses the decision and
     keeps all candidates.
   - **Forwarded votes.** A forwarded vote cannot replace a direct vote of the same operator. A forwarded vote costs the
     forwarder no trust. Only the origin of a vote is penalised, and only for hits of its own allowlist or its own clients.
   - **Wider report.** A report for a wider target than an existing decision does not confirm it and does not create a second
     decision. Only a decision that covers the report confirms it.
   - **Release.** With `canary_required = true`, a decision is released only when a canary sub-master has confirmed the observe
     version and the canary period has passed since that delivery. A sub-master that becomes a canary later receives the observe
     version of every decision that is still in the canary stage. After the release, every sub-master receives the block version.
   - **Pause and withdrawal.** A single manual dispute pauses a decision for `dispute_pause`, up to `dispute_pause_max` in total.
     A dispute quorum of `k_dispute` operators whose weights reach `t_dispute` withdraws an unconfirmed decision and blocks the
     target for `withdraw_cooldown`. A confirmed decision is not withdrawn automatically; it goes into review (`review_needed`,
     see 10.1). An administrator of the community master withdraws a wrong decision with the button **Zurückziehen** on the
     card of the decision in the panel page **Community** (role `admin`, a reason is required), or with
     `POST /api/v1/community/decisions/{id}/withdraw`; `swarmblockctl` has no command for it.
   - **Disputes.** A dispute is accepted only if it comes from a sub-master with receive mode `apply`, an operator ID and a trust
     value of at least `dispute_min_trust`, and it comes from the origin. Automatic disputes come only from a sub-master whose own
     allowlist or own client was hit, and they go only to the upstream master that sent the decision. They never pause or withdraw
     anything. Manual disputes come from operators and have their own budget per operator and hour, `dispute_max_per_hour`. No program sends manual disputes yet, although the community master evaluates them: no command
     or panel button sends them, so until this changes an administrator withdraws a wrong decision as described above.
   - **Refusals.** A refused contribution is audited at most once in 10 minutes per peer and reason. Limited disputes are audited in
     the same way.

7. **Check that it works**
   - `swarmblockctl community status` shows the open candidates, the canary and distributed decisions, and the disputes. The same
     view exists under `GET /api/v1/community` and on the panel page **Community** (role `viewer` or higher).
   - `swarmblockctl peer list` and `swarmblockctl peer show <peer-id>` show the connection state, role, receive mode and trust of
     each peer.
   - Audit entries of the community master: `community.decision_created`, `community.decision_promoted`,
     `community.decision_confirmed`, `community.decision_withdrawn`, `community.dispute`, `community.dispute_review`,
     `community.contribution_rejected`, `community.limit_exceeded` and `community.trust_penalty`. Of a sub-master:
     `decision.adopt` (field `quorum`), `decision.withdraw` and `peer.reject`.
   - Metrics: `swarmblock_peer_decisions_adopted_total` and `swarmblock_peer_decisions_withdrawn_total` (label `zone`) and
     `swarmblock_peer_messages_total` (label `result`). There are no community-specific metrics and no community alarms.

8. **Common problems**

   | Symptom | Cause and check |
   |---|---|
   | No community decision at all | Fewer than `k` different `operator_id` values with a vote. Check that each sub-master has the receive mode `apply` and a trust above 0. |
   | Candidates stay open | Votes do not reach `k` for any scenario, or `scenario_disagreement`. Check which scenarios the sub-masters report. |
   | Decision stays in the canary stage | No canary sub-master has confirmed the observe version, or the canary period has not passed. Check `--canary true` on a connected sub-master. |
   | Community block waits on a sub-master | The zone does not set `community_counts_as_quorum`, or the trust of the community peer is below `t_peer`. The normal quorum then needs `k_peer` votes. |
   | `peer.reject` on a sub-master | A message was refused, for example with the reason `bad_signature`. Compare the fingerprints of the offer again. |
   | Peer does not connect | Neither side reaches the endpoint of the other, or the two sides have not imported each other. The master with the smaller `master_id` connects. |
   | Confirmed decision in review | The administrator decides with `POST /api/v1/community/decisions/{id}/withdraw` (see 10.1). |

### 10.3 Access master with portal


An access master serves small masters: small installations without an operator of their own. It holds the accounts, issues
enrollment tokens and runs the portal, where people register and sign in with an e-mail link or with OIDC (10.4). It is an
ordinary master with `[access] enabled = true`.

The access master stores its community master: `community_id` names it, and `community_key_file` contains its public key.

1. **Get the community key.** Export the offer on the community master (10.2, step 3) and copy it to the access master. The
   offer contains the public key as Base64 in the signed envelope. This command decodes it into the raw key file. It needs
   `python3`:
   ```sh
   python3 -c 'import base64, json, sys
   env = json.load(open(sys.argv[1]))
   offer = json.loads(base64.b64decode(env["payload"]))
   sys.stdout.buffer.write(base64.b64decode(offer["public_key"]))' /tmp/offer-community.json > community-c.pub
   chmod 0644 community-c.pub
   wc -c community-c.pub
   ```
   Expected output: `1984 community-c.pub`. Put the file in the configuration directory of the access master, under the path from
   `community_key_file` (master guide). The file is binary: the public Ed25519 key and the ML-DSA-65 key. Its key ID is the
   `key_id` of the offer. A file of another length is refused at start.

2. **Configure `[access]` and `[access.portal]`** in the `master.toml` of the access master. Add these keys to the file from the
   master guide, and keep its `master_id` and `data_dir`; a key that already exists is changed, not entered a second time.

   ```toml
   operator_id = "operator-x"
   server_names = ["access.example.org"]
   enroll_public_endpoint = "access.example.org:7444"

   [access]
   enabled = true
   zone = "access"                                   # zone of the access decisions (default "access")
   endpoint = "access.example.org:7444"              # host:port of the enrollment listener, as small masters reach it
   client_endpoint = "access.example.org:7443"       # host:port of the client listener, as small masters reach it (required)
   community_id = "community-c"                      # master_id of the community master
   community_key_file = "/etc/swarmblock/community-c.pub"
   reregister_cooldown = "7d"                        # waiting time after a self-deletion (default "7d")

   [access.portal]
   enabled = true
   listen = "0.0.0.0:8444"                           # TLS listener of the portal
   public_url = "https://portal.example.org"         # https, without path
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

   - `access.endpoint` is the address of the enrollment listener (`enroll_listen`, default port `7444`), as small masters reach
     it. Small masters join through this listener.
   - `access.client_endpoint` is the address of the client listener (`client_listen`, default port `7443`), as small masters
     reach it. After joining, they exchange messages there and renew their certificate. Without this key, the access master
     does not start.
   - The portal needs `smtp` or at least one provider `[[access.portal.oidc]]` (10.4). Without one of the two, the master does not
     start.
   - With `enabled = false` in `[access.portal]`, the access master runs without a portal. Small masters can still join with a
     token that an administrator issues (step 3).
   - `trusted_proxies` names the reverse proxies in front of the portal (addresses or prefixes). Only their `X-Forwarded-For`
     names the client; other peers are never trusted.
   - `disposable_domains_file` (optional) names a file with disposable domains that are refused.

   Secret files (`password_file`, `client_secret_file`) and the community key file are read only if they are regular files
   without a symbolic link, owned by the user who runs the master, or by root. Secret files must not have rights for group or
   others, for example mode `0600`.

   Restart the master and check the log with the commands of the master guide (sections "Start" and "Check").

   The access zone is created with the default policy at the first start. The master does not start if the e-mail
   canonicalisation differs from the one stored at the first start; the error message names `dot_insensitive_domains` and
   `plus_insensitive`. Restore the previous values. The rules must not change after the first registration.

3. **Create the first account and token.** Run this on a workstation where `swarmblockctl` is set up for the access master.
   The e-mail address is read from a file, never passed as an argument:
   ```sh
   printf '%s\n' 'person@example.org' > /tmp/identity.txt
   swarmblockctl access create --identity-file /tmp/identity.txt
   rm /tmp/identity.txt
   swarmblockctl access list
   ```
   `access list` shows the accounts with a hidden identity. Take the account ID from it and create an enrollment token.
   The token is printed once on stdout. Save it in a file with mode `0600`:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   People can also register themselves in the portal; their accounts then appear in `access list`.

4. **Manage accounts**

   ```sh
   swarmblockctl access show <account-id>
   swarmblockctl access stats <account-id>
   swarmblockctl access suspend <account-id>
   swarmblockctl access resume <account-id>
   ```

   `access show` prints the account with its keys and counters as JSON; `access stats` prints the counters. `access suspend`
   and `access resume` block and unblock an account. `access remove <account-id>` removes it. With `--ban`, it also creates a
   ban entry; for an old account, `--identity-file <file>` together with `--ban` takes the address for this entry from the file.

5. **Lift a ban.** An administrator lifts the ban entry of an address. The address is read from a file or from stdin with `-`,
   and is never passed as an argument:
   ```sh
   printf '%s\n' 'person@example.org' | swarmblockctl access unban -
   ```
   The lifting is recorded in the audit log (`access.ban_removed`). After that, the address can register again, unless a waiting
   time after a self-deletion is still running.

### 10.4 OIDC sign-in at the portal


By default, the portal signs in users with a one-time e-mail link. In addition, you can connect identity providers with
OpenID Connect (OIDC), for example Google, Microsoft Entra, GitLab or Keycloak. Without entries
`[[access.portal.oidc]]`, only the e-mail link is offered.

Only providers with OIDC discovery are supported: they publish their endpoints and keys under
`<issuer>/.well-known/openid-configuration`. GitHub is not supported, because it offers no OIDC for user sign-in.

**Network targets.** The master checks every address it connects to (discovery, keys and tokens):

- Public addresses are allowed.
- Private addresses (for example 10.x, 172.16.x to 172.31.x, 192.168.x, IPv6 fc00::/7) are allowed only for the host of the
  `issuer_url`. A provider on the internal network works if its endpoints are on this host.
- Loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10, for example the metadata service of a cloud provider)
  and multicast addresses are always refused.
- The connection to a provider is direct. The environment variables `HTTP(S)_PROXY` are not used.

#### 10.4.1 Configuration

```toml
[[access.portal.oidc]]
name = "google"                              # unique; the button of the provider carries this name; no "/"
issuer_url = "https://accounts.google.com"   # https only
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/etc/swarmblock/oidc-google-secret"
allowed_email_domains = ["gmail.com"]        # required: the e-mail domains for which this provider vouches

[[access.portal.oidc]]
name = "keycloak"
issuer_url = "https://sso.example.org/realms/main"
client_id = "swarmblock"
client_secret_file = "/etc/swarmblock/oidc-keycloak-secret"
allowed_email_domains = ["example.org"]
```

- `name` is the label of the sign-in button and part of the start path (`/oidc/<name>/start`). Names must be unique.
- `allowed_email_domains` is **required**: without it, the master does not start. Each entry is exactly one domain; subdomains
  are not included, so `example.org` does not allow `mail.example.org`. An address from another domain is refused (reason
  `domain`).
- `allowed_email_domains = ["*"]` allows all domains. Use this only with providers that really check addresses. With a
  self-hosted Keycloak or GitLab with open registration, or with a domain that someone else can register, an attacker can
  create `victim@example.org` there. Therefore set the list for each provider separately.
- The client secret is never in the configuration, but in `client_secret_file`: a regular file without rights for group or
  others, at most 4 KiB. The secret does not end up in logs or in the audit.
- The discovery document is read when the master starts. A provider that cannot be reached is tried again every minute; the
  portal runs without it in the meantime, and its button is not shown. After a successful discovery, the document is no
  longer read: start the master again after the endpoints of the provider change.

#### 10.4.2 Register the redirect URI with the provider

All providers use one common callback path, derived from `public_url`:

```
<public_url>/oidc/callback
# Example: https://portal.example.org/oidc/callback
```

Enter exactly this URI as the authorised redirect URI at the provider, with the same scheme, host and path. The sign-in uses
the authorization code flow with PKCE. The client secret belongs to a web application at the provider.

#### 10.4.3 What is accepted

- **Only verified e-mail addresses.** The ID token must carry `email` and `email_verified: true`. Without a verified address,
  there is no sign-in (reason `email_unverified`).
- **Providers without `email_verified`** (for example Microsoft Entra in a company tenant) can be accepted with
  `trust_unverified_email = true`. A missing claim is then accepted; an explicit `false` is always refused. Use the switch
  only for tenants that belong to your organisation, and only with the own domains of the tenant:
  ```toml
  [[access.portal.oidc]]
  name = "entra"
  issuer_url = "https://login.microsoftonline.com/<tenant-id>/v2.0"
  client_id = "<application-id>"
  client_secret_file = "/etc/swarmblock/oidc-entra-secret"
  allowed_email_domains = ["example.org"]
  trust_unverified_email = true
  ```
  **Warning:** with this switch you trust the provider to check the addresses of these domains. An account on these domains
  can then be created without a verified address.
- **Disposable addresses** (list `disposable_domains_file`) are refused also at OIDC sign-in (reason `disposable`).
- **Blocked identities** are refused. Both the e-mail address and the provider account (issuer and subject) can be banned
  (reason `banned`).
- **The waiting time after a self-deletion** also applies to OIDC sign-ins (reason `cooldown`).
- **Signing algorithms.** The ID token must be signed with `ES256`, `ES384`, `RS256` or `EdDSA`. Tokens with `alg: none` and
  HMAC tokens are refused.

#### 10.4.4 One account, two ways to sign in

An account belongs to one e-mail address, no matter how the owner signs in:

- Someone who registered with an e-mail link and later signs in with OIDC using **the same verified address** ends up in the
  **same account**. At the first OIDC sign-in, the provider account is bound to it, and the owner is notified by e-mail (audit
  action `access.oidc_bound`). This e-mail names the provider and contains neither the subject nor a token.
- A new person who signs in with OIDC creates an account if the address is still unknown.
- A provider account (issuer and subject) belongs to exactly **one** account. If it later shows a **different** address, the
  sign-in is refused (reason `other_address`). No second account is created. The same applies if the account is already bound
  to another provider account (reason `other_subject`).
- The binding is stored as a keyed hash, never in plain text. A refused sign-in of an already known address is audited as
  `access.oidc_rejected` with the provider, the reason and a short hash of the address, at most once per address and hour.
  The address itself is never written.

#### 10.4.5 Check the operation

- The sign-in page shows one link for each ready provider. Without a ready provider, only the e-mail link is shown.
- The discovery document of a provider can be checked with
  `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- A failed sign-in shows only a general message. The audit entry `access.oidc_rejected` (field `reason`) contains the refusals
  of a known address: `banned`, `other_address`, `cooldown`, `rate_limited` and `other_subject`. Refusals that happen before the
  address is known (for example `email_unverified`, `domain`, `disposable`, or a failed token exchange) are not recorded in the
  audit log.

### 10.5 Lift a ban


The ban entry of an address is lifted with `swarmblockctl access unban -`, as described in 10.3, step 5.

### 10.6 Small master joins a community through an access master


A small master is an ordinary master from chapters 1 to 10 without an operator of its own. It joins a community through an
access master (ADR-0014). After joining, the community master is a peer of the small master with the role `upstream_community`.
A master can join only if it is not an access master and does not run a community role (`[community] enabled = false`).

1. **Prepare the small master.** Install and initialise it with one of the master guides (chapter 1.3), with its own `master_id` and its own admin
   API (`admin_listen` and an API token, set up for `swarmblockctl` as in chapter 2.1). It needs no `[access]` section and no
   `[community]` section.

2. **Get a token from the access master.** The token belongs to an account of the access master (10.3, step 3). Run this on the
   workstation that is set up for the access master:
   ```sh
   swarmblockctl access token create <account-id> > /tmp/join-token.txt
   chmod 0600 /tmp/join-token.txt
   ```
   A token is used once. Delete the file after joining.

3. **Join.** Run the command on the workstation that is set up for the small master (its admin API is in `ctl.toml`, as in
   chapter 2.1):
   ```sh
   swarmblockctl community join \
     --token-file /tmp/join-token.txt \
     --send --receive-mode observe \
     --accept-policy accept-community.json
   rm /tmp/join-token.txt
   ```
   - `--token-file` is the token from step 2; `-` reads it from stdin.
   - `--send` sends the block decisions of this master to the access master and through it to the community. Without this
     option, the small master only receives.
   - `--receive-mode` is `apply`, `observe` or `none` for the community proposals. Start with `observe`.
     If you switch to `apply` later, blocks observed before stay observed until they expire; new ones are enforced.
   - `--accept-policy` (JSON file, same format as `accept.json` in 10.1) limits which forwarded proposals are adopted. Without
     it, none is adopted.

   The output names the access master, the account ID and the community master. The private key of the small master stays in
   its key store, and the certificate of the small master renews itself.

4. **Check the join**

   ```sh
   swarmblockctl peer list
   swarmblockctl peer show <community-master-id>
   ```

   The community master appears as a peer with the role `upstream_community`. The panel page **Community** has a form for
   joining with the same options.

5. **Leave.** Leaving withdraws the decisions adopted from the community and removes the peer, the membership and the
   credentials of the small master. A new join needs a new token:
   ```sh
   swarmblockctl community leave
   ```
   The command asks for confirmation; in scripts, pass `--yes`.

Notes:

- **Joining again.** Community blocks that the small master adopted before it left are not adopted again after a new join.
  They are missing until they expire (`max_ttl` of the community master, default 24 hours).
- **Do not keep the peer disabled for long.** While the community peer is disabled, the small master does not renew its
  certificate. If it expires, only leaving and a new join with a new token help. To stop only the receiving, set
  `swarmblockctl peer update <community-master-id> --receive-mode none`.


---

## 11. Keys of master.toml


From `internal/master/config.go`. Unknown keys are refused. Durations use Go syntax (`10m`, `1h`) or whole days with `d`
(`7d`).

| Key | Default | Meaning |
|---|---|---|
| `master_id` | none, required | ID of this master, `[a-z0-9-]`, 1 to 64 characters. |
| `data_dir` | none, required | directory of `master.db` and the keys in `keys/`. |
| `passphrase_file` | empty | file with the keystore passphrase (owned by the user of the master or by root, mode 0600 or stricter). |
| `client_listen` | `0.0.0.0:7443` | listener for clients and bouncers (mutual TLS). |
| `enroll_listen` | `0.0.0.0:7444` | listener for enrollment (server TLS, one-time tokens). |
| `metrics_listen` | `127.0.0.1:9464` | metrics, plain HTTP `GET /metrics`. Outside loopback, `metrics_token_file` is required. |
| `metrics_token_file` | empty | bearer token for `/metrics`. Required if `metrics_listen` is not loopback. |
| `server_names` | `["localhost", "127.0.0.1"]` | names and addresses in the server certificate. |
| `enroll_public_endpoint` | `localhost:7444` | `host:port` of the enrollment listener, as the clients reach it. It goes into the token. Its host must be in `server_names`. |
| `admin_networks` | empty | CIDR prefixes that are never blocked (own networks of the master). |
| `admin_listen` | empty (no admin API) | address of the admin API. On loopback without a certificate it is plain HTTP. Any other address needs `admin_cert_file` and `admin_key_file`, and the source must be allowed by `admin_allowed_networks`. |
| `admin_cert_file`, `admin_key_file` | empty | certificate and key of the admin API. Set both or neither. |
| `admin_panel_dir` | empty | directory with the built web panel, served by the admin listener. |
| `admin_allowed_origins` | empty | origins (`https://host:port`) that may sign in and write. |
| `admin_allowed_networks` | empty | CIDR prefixes that may use a non-loopback `admin_listen`. |
| `admin_allowed_sources` | empty (loopback and `admin_allowed_networks`) | CIDR prefixes of the addresses that may connect to the admin API. |
| `admin_trusted_proxies` | empty | CIDR prefixes of proxies whose `X-Forwarded-For` header counts. |
| `operator_id` | empty | operator name in peer offers (chapter 10). |
| `peer_listen`, `peer_endpoint` | empty | federation listener and its address, as peers reach it (chapter 10). |
| `cert_validity` | `7d` | lifetime of client and bouncer certificates. They are renewed when a third of the lifetime is left. |
| `list_validity` | `1h` | `valid_until` of signed block lists and control frames. |
| `signal_window` | `10m` | signals whose `observed_at` is further from now are refused. |
| `dedup_window` | `1h` | how long signal IDs of a client are remembered against repetition. |
| `dedup_capacity` | `10000` | remembered signal IDs per client. Beyond that, signals are refused. |
| `max_admin_wide_ttl` | `7d` | longest lifetime of an administrative wide block (block of a prefix that is wider than one address). |
| `max_wide_blocks` | `100` | allowed administrative wide blocks. `0` allows none. |
| `log_keep` | `100000` | kept change-log entries per zone. |
| `max_concurrent_handshakes` | `16` | concurrent TLS handshakes per listener (1 to 65536). |
| `max_connections` | `512` | open connections per listener. |
| `max_connections_per_ip` | `32` | open connections per address (IPv6: per /64). Must not exceed `max_connections`. |
| `max_streams_per_client` | `2` | streams per client. A new stream ends the oldest one. |
| `max_streams_total` | `20000` | streams in total. Beyond that, new streams get `429`. |
| `audit_retention` | `365d` | how long audit entries are kept. |

Block `[limits]`: rate limits per client and per source address, all above zero.

| Key | Default | Meaning |
|---|---|---|
| `signals_per_minute`, `signals_burst` | `120`, `30` | signal uploads |
| `heartbeat_per_minute`, `heartbeat_burst` | `12`, `4` | heartbeats |
| `stream_per_minute`, `stream_burst` | `12`, `4` | opening block list streams |
| `renew_per_minute`, `renew_burst` | `6`, `3` | certificate renewals |
| `enroll_per_minute`, `enroll_burst` | `6`, `3` | enrollment attempts |

Block `[[known_services]]` (optional, section 8.4):

| Key | Meaning |
|---|---|
| `name` | `[a-z0-9-]`, unique, at most 48 characters |
| `scope` | `global` (the entries go into the allowlist of every zone) or `community` (protects only locally) |
| `urls` | at least one `https://` address of a network list of the vendor |

---

## 12. Troubleshooting

Search for the message that you see in the left column. The middle column names the usual cause. The right column says what to do.
Messages are quoted as the programs print them. Text after `...` varies. Messages of the master are in the master guide,
section "Troubleshooting".

| Message or symptom | Cause | Fix |
|---|---|---|
| `unknown key in <file>: <key>` (master) or `unknown key <key>` (client, enforcer) | a key with a typo or in the wrong table | compare with chapter 11 and the tables in [CLIENT.md](CLIENT.md); a key in the wrong table is also unknown |
| `token file: file ...: mode 644 is too permissive` (`swarmblockctl`) | the token file is readable by others | `chmod 0600 <file>`; create it with `install -m 0600` |
| `user create ... mode 644 is too permissive` | the password file has the same problem | `chmod 0600` on the password file |
| `422 unprocessable: invalid policy: ... allow_single_client: max_trust * per_client_cap (1.8) must reach t_local (3)` | `allow_single_client` is on, but one client cannot reach the threshold | set `per_client_cap` to 4 (4.3) or do without the one-client mode |
| `307 Temporary Redirect` at `client approve` | the client ID is empty, so the ID part of the path is missing | take the ID from the first column of `client list --zone default` (chapter 4.4) |
| `client list` shows no rows after enrollment | the token was not used or the enrollment failed | repeat the enrollment ([CLIENT.md](CLIENT.md)) with a new token; read the output of `enroll` |
| `client status` ... `cannot reach the enforcer at /run/swarmblock/enforcer.sock` | the enforcer does not run, or the command runs as another user | start `swarmblock-enforcer.service`; run the status command with `sudo -u swarmblock` |
| `the enforcer needs CAP_NET_ADMIN` | the enforcer was started without the capability | start it through `swarmblock-enforcer.service` (the unit sets `CAP_NET_ADMIN`) |
| Enforcer does not start, error at `master_endpoints` | `master_endpoints` is missing or names a host name | enter the IP address of the master as an IP literal ([CLIENT.md](CLIENT.md)) |
| `scenario package: open ... permission denied` (client log) | the package file has mode `0600` (for example written under `umask 077`) | `sudo chmod 0644 /etc/swarmblock/scenarios.pkg`, then restart the daemon |
| `scenario package: open ... (symlinks are refused)` | the path is a symbolic link | put a regular file at the path |
| `master.pub` present, enforcer reports an error reading the key | the file has mode `0600` | `sudo chmod 0644 /etc/swarmblock/master.pub` ([CLIENT.md](CLIENT.md)) |
| Client log: `master reachable`, then `enforcer did not accept the addresses` and a reconnect loop | the enforcer is missing, so the daemon cannot protect the addresses of the master | start the enforcer first ([CLIENT.md](CLIENT.md), section "Start the services") |
| Client log: `heartbeat: /v1/heartbeat: HTTP 429` | the rate limit of the master for heartbeats; it follows a reconnect loop | fix the loop first; the limit applies per client (`[limits]`) |
| Client log: HTTP `401` from the master, again and again | the client waits for approval | normal until the approval (4.4) |
| `refused: unknown scenario` (or reason `unknown` in the audit log) | the scenario name is not in the zone policy | rename the scenario or add the name to the policy (chapter 6.1) |
| `decision list` is empty after the second burst | the policy: the score is below `t_local`, the trust below 0.3, the span below `min_span_secs`, or the zone has more than one client with `k` above one | check the four conditions from 4.2 with `zone policy get` and `client list` |
| `alarm` in `client list` (column ALARM) | an open alarm | read chapter 8.2 for the name in `audit`; the first action is in the table |
| `enforcer_unreachable`, `enforcer_list_expired` | the enforcer or the connection to the master is interrupted | check `systemctl status` of both services and the network to port 7443 |
| `dry_run_unrequested` | the enforcer of the client runs in dry run, the master did not ask for it | set `dry_run = false` in `enforcer.toml`, restart the enforcer (chapter 8.3) |
| `known_service_failed` | the vendor list cannot be read | check the URL from the master host with `curl -I` (chapter 8.4) |
| `docker-reader`: `216/GROUP` | Docker is not installed, so the group `docker` does not exist | install Docker and then restart the reader ([CLIENT.md](CLIENT.md)) |
| `swarmblockctl` TLS error or refusal because of `X25519MLKEM768` | the admin server does not negotiate a post-quantum key exchange | use the current server built from Go; the client refuses classic TLS on purpose |

---

## 13. PostgreSQL and a standby master

In the large mode the master keeps its data in PostgreSQL. Two master instances can share one database: the leader
runs everything, and the standby waits until the leader is gone. Helpers that serve clients in parallel are not built
yet (see 13.6), so only the leader has open ports.

### 13.1 Requirements

- PostgreSQL 18 with OpenSSL 3.5 or newer. The server offers only the hybrid key exchange `X25519MLKEM768` over TLS 1.3.
- A server certificate with an ECDSA key. Go and OpenSSL do not agree on ML-DSA certificates for the server yet
  ([ADR-0028](../adr/0028-ml-dsa-65-certificates-and-signatures-for-relayed-data.md)), so this one exception to the
  ML-DSA rule stays until both sides support it.
- A Linux server: the master sets `client_connection_check_interval` on every session, which needs `POLLRDHUP`.
- Connect the master directly to PostgreSQL. A connection pooler in transaction mode (PgBouncer) does not work: the
  master holds session locks on its connection.

Server settings (tested with `postgres:18-trixie`):

```
ssl = on
ssl_cert_file = 'server.pem'
ssl_key_file = 'server.key'
ssl_groups = 'X25519MLKEM768'
ssl_min_protocol_version = 'TLSv1.3'
```

Server certificate (the name in the certificate must be the host name in the DSN):

```
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -subj "/CN=db.example.org" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 -sha256 \
  -extfile ext.cnf -out server.pem    # ext.cnf: subjectAltName=DNS:db.example.org
```

Create an empty database for swarmblock with a role that owns it, for example `CREATE DATABASE swarmblock OWNER swarmblock;`.

### 13.2 Configuration

In `master.toml`:

```toml
[postgres]
dsn_file = "/etc/swarmblock/postgres.dsn"    # connection string with the password, mode 0600
ca_file  = "/etc/swarmblock/postgres-ca.pem" # CA of the server certificate; needed for a host that is not local
```

The DSN file holds one line, for example `postgres://swarmblock:PASSWORD@db.example.org:5432/swarmblock`. A host that is
not local is only accepted over TLS 1.3 with `X25519MLKEM768`. Without `ca_file` such a host is refused with an error
that names `ca_file`. A local socket or loopback address works without `ca_file`. A loopback address without TLS asks for SCRAM password
authentication, so another local user who takes the port cannot get the password in clear text; a Unix socket keeps
peer authentication. Without a `[postgres]` section the
master uses SQLite as before. The password never appears in an error or a log line.

### 13.3 Init and keys

1. On the first host: `swarmblock-master init -config master.toml`. It opens the database, creates the CA and the
   signing key, and binds the database to the signing key. It refuses a database that is already initialised.
2. Copy exactly two files from `data_dir/keys` of the first host to the same directory on the standby host:
   `keys/ca.key` and `keys/signing.key`, mode 0600. Do not copy the whole directory. The other keys (the TOTP key of
   the panel, the access root key and the community link key) are made later and stored in the database, sealed with
   the passphrase. A takeover finds them there.
3. Both hosts use the same passphrase, in `passphrase_file` or in the systemd credential. Without it the standby cannot
   open the keys.
4. The database holds the sealed entries too. Anyone who can read the database can try passphrases offline against them,
   so use a random passphrase, for example from `openssl rand -base64 32`, and protect database backups like the key files.

### 13.4 Run, standby and failover

Run `swarmblock-master run -config master.toml` on both hosts:

- The first instance takes the leader lock (a session advisory lock of PostgreSQL), migrates the database and serves.
- The other instance logs `standby: another master holds the leader lock`, then waits. It opens no listener, runs no
  job and does not migrate. It tries again every 2 seconds.
- When the leader stops, the lock goes with its database session. If the leader's host dies without closing the
  connection, the server notices through TCP keepalives after about 9 seconds. The keepalives are set on every session
  of the master, not only on the lock.
- The standby takes the lock, raises the leader epoch and starts serving.
- A leader that loses the lock (for example after a database restart or a network cut) stops its listeners and jobs at
  once, writes nothing more and exits with an error. systemd starts it again after 5 seconds (`Restart=on-failure` in
  the unit), and Docker restarts it (`restart: unless-stopped` in the compose file). It comes up as standby.
- Every write that changes data checks the epoch after the write lock, so a leader that was cut off cannot change data any
  more. Four timestamp updates (last seen of clients and sessions, last use of API tokens, last login of users) do not
  check it; a cut-off leader can still set them, which does no harm.

Known limit: a transaction that is idle on the dead host is ended by the keepalives. A statement that is still running
on the dead host ends once the keepalives have declared the host dead and the server has checked the connection (every 2
seconds, `client_connection_check_interval`). This needs a Linux server; elsewhere the standby waits for the statement
timeout (30 seconds). Measured once on 2026-12-25 with PostgreSQL 18.7 in a container of its own: the lock passed to the
standby 5.8 seconds after the network cut, against 25.8 seconds without the setting.

Tested on 2026-12-25 with two `swarmblock-master` processes in containers on PostgreSQL 18, with a panel user and an
enrolled client:

| Event | Time until the standby serves |
|---|---|
| leader killed with `kill -9` | about 0.4 s |
| leader cut off from the network while a write transaction is open | about 11 s |

After the kill the enrolled client was back on the new leader about 1 s after the take-over. After the network cut it
was back about 22 s after the cut: its own detection of the lost connection takes about 10 s. The client kept its
identity; no enrollment was needed. The panel user created on the first leader logged in on the standby after the
take-over, with its TOTP code.

Scores of signals in memory are lost at a take-over, as they are at a restart. Active blocks are in the database and stay.

### 13.5 Clients and offline commands

Only the leader has open ports (`client_listen`, `enroll_listen`, the admin API). The standby closes them, so a
connection to it is refused.

- Use one name for both masters: one DNS record with an address for each master. Put this name in `[master] url` and
  `addr` of `client.toml`, and in `enroll_public_endpoint`. The name must be in `server_names`. A client tries the
  addresses in turn: if the standby refuses, it goes on to the leader. We tested this with both addresses in the name.
- In `enforcer.toml` list the IP address of each master in `master_endpoints`. Host names are refused there. If the
  master address is not in `master_endpoints`, the enforcer protects it only after its rate limit of one minute, and a
  warning `master protection: enforcer did not accept the addresses` is logged until then.
- If no master is up, the name has no reachable address. The client retries with growing waits, up to 60 seconds.

`swarmblock-master token create` and `api-token create` work with the same `master.toml` while the leader runs. They do
not migrate: a database with pending migrations is refused.

### 13.6 Not possible yet

- Helpers that serve clients in parallel. One leader serves all clients.
- Moving an existing SQLite database into PostgreSQL. Start with an empty PostgreSQL database.
- Returning from PostgreSQL to SQLite.

## Appendix

### A. Build from source

Requirements on the build host: `git`, `make`, Docker (or Colima). Go is not needed on the host, because the Makefile runs it
in the image `golang:1.27.5-trixie`.

```sh
git clone --branch <branch> <repository-url> swarmblock
cd swarmblock
make check
make build
```

Replace `<branch>` with the branch you build, and `<repository-url>` with the repository URL. `make check` runs `gofmt`,
`go vet` and the tests; the expected result is `ok` for every package, and no line starts with `FAIL`. `make build` writes the
static binaries for the platform of the Docker host to `dist/bin/`: `swarmblock-master`, `swarmblock-client`,
`swarmblock-bouncer` and `swarmblockctl`.

The installation of the binaries on the master host is in the master guide, and on the client host in [CLIENT.md](CLIENT.md).
On an admin machine, install `swarmblockctl` from the packages (section 2.1).

For your own container image of the master: `make images` (see `packaging/README.md`).

### B. Client packages from source


Use this if you run your own package repository, or if you want the `.deb` and `.rpm` files of your own build.

```sh
cd <repository-path>
make client-packages
make client-packages-test
ls dist/client-packages
```

Expected output of the last command: eight files, the `.deb` and the `.rpm` of `swarmblock-client` and of `swarmblockctl`,
with the names `swarmblock-client_<VERSION>-1_<arch>.deb`, `swarmblock-client-<VERSION>-1.<arch>.rpm`,
`swarmblockctl_<VERSION>-1_<arch>.deb` and `swarmblockctl-<VERSION>-1.<arch>.rpm`, for `x86_64` and `aarch64`. The tests print
no line `FAIL`.

Install a package file on a test host. Unlike `dpkg -i` and `rpm -i`, these commands also install the dependencies (`systemd`
and the recommended `nftables`):

```sh
sudo apt-get install ./dist/client-packages/swarmblock-client_<VERSION>-1_<arch>.deb    # Debian, Ubuntu; arch amd64 or arm64
sudo dnf install ./dist/client-packages/swarmblock-client-<VERSION>-1.<arch>.rpm         # Rocky, Alma, RHEL; arch x86_64 or aarch64
```

Tests: `make client-packages-install-test` installs the packages in containers with `debian:12-slim` and `rockylinux:9`.
`make client-packages-repo-test` runs the path of [CLIENT.md](CLIENT.md) completely in containers: a local Forgejo with the
test owner and token, guests with Debian 12, Ubuntu 24.04 and Rocky Linux 9 with systemd, the installation with the commands of
this guide, a changed index or a changed package that must be refused, the upgrade and the removal. It needs Docker, loads the
guest images if they are missing, and takes several minutes.


### C. Private registry


The registry in [CLIENT.md](CLIENT.md) is public. Two cases differ.

- Your own Forgejo uses a certificate from your own certificate authority (CA). Install this CA certificate first. On Debian
  and Ubuntu, copy it to `/usr/local/share/ca-certificates/` (file name ends in `.crt`) and run `sudo update-ca-certificates`.
  On Rocky, Alma and RHEL, copy it to `/etc/pki/ca-trust/source/anchors/` and run `sudo update-ca-trust`.
- Your Forgejo has private packages. Without a token, the registry then answers with `401` or `404`. Create a personal access
  token with the right `read:package`. Do not write it into a command line, because it then ends up in the shell history.

Debian and Ubuntu:

```sh
sudo install -d -m 0700 /etc/apt/auth.conf.d
sudo touch /etc/apt/auth.conf.d/swarmblock.conf
sudo chmod 0600 /etc/apt/auth.conf.d/swarmblock.conf
sudoedit /etc/apt/auth.conf.d/swarmblock.conf
```

The file has three lines. In the editor, replace `<user>` and `<token>`:

```text
machine git.ar21.de
login <user>
password <token>
```

Rocky, Alma and RHEL: open `/etc/yum.repos.d/swarmblock.repo` with `sudoedit` and add the lines `username=<user>` and
`password=<token>` in the section `[swarmblock]`. After that, only root may read the file:

```sh
sudo chmod 0600 /etc/yum.repos.d/swarmblock.repo
```

### D. Nginx panel (not needed)

The image `swarmblock-panel` (nginx) serves the static files of the panel on port 8080 on loopback. It is an alternative to the
panel in the master image and is **not needed for normal operation**. A TLS reverse proxy in front of it serves the panel and
forwards `/api/v1` to the admin listener. The proxy example in `web/README.md` (Caddy and nginx) shows the forwarding. In
`master.toml` of the master:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]               # the address of the proxy
admin_allowed_origins = ["https://panel.example.org"] # exactly the origin that the browser sees
```

The client address for the audit log comes from `X-Forwarded-For` only if the connection comes from an address in
`admin_trusted_proxies`. Panel and API must have the same origin in the browser.
