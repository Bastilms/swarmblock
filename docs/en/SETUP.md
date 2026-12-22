English | [Deutsch](../de/SETUP.md)

# swarmblock – Setup, step by step

All commands and configuration keys are taken from the code and the example configurations
(`crates/*/examples/*.toml`, clap definitions in `src/main.rs` resp. `crates/swarmblock-cli/src/cli.rs`).
What is not implemented is listed in [STATUS.md](STATUS.md). How it works is explained in
[ARCHITECTURE.md](ARCHITECTURE.md).

**Important note up front:** The client daemon only starts with a **scenario package signed by the master
key** (`scenario_package`, see [Step 8.5](#85-scenario-package)). The master creates and signs it with
`swarmblock-master scenario sign`. Distribution to the clients is manual: the master does not push scenarios.
Without this package, detection on clients does not run.

Contents:

1. [Prerequisites](#1-prerequisites)
2. [Building](#2-building)
3. [Set up the master](#3-set-up-the-master)
4. [Admin access](#4-admin-access-api-token-ctl-panel)
5. [Zone, policy, enrollment token](#5-zone-policy-enrollment-token)
6. [Web panel](#6-web-panel)
7. [Dry run during the introduction phase](#7-dry-run-during-the-introduction-phase)
8. [Set up the client](#8-set-up-the-client)
9. [Remote bouncer](#9-remote-bouncer)
10. [Peering two masters](#10-peering-two-masters)
    - [10a. Setting up a community master](#10a-setting-up-a-community-master)
11. [Operation](#11-operation)
12. [Troubleshooting](#12-troubleshooting)

## Overview: setup order

```text
 MASTER        3.1 directories and config -> 3.3 init (once) -> 3.4 start (systemd) or 3.5 (Compose)
   |
 ADMIN         4.1 API token -> 4.2 swarmblockctl + CA export -> 4.3 panel users (optional)
   |
 ZONE          5 zone, policy, enrollment token            (6 web panel, 7 dry run: optional)
   |
 CLIENT        8.0 package install -> 8.1 users -> 8.2 client.toml -> 8.5 scenario package
   |           -> 8.3 enroll with token -> approve (client approve [--expect-address <ip>])
   |           -> 8.4 enforcer.toml -> 8.6 start and status check
   |
 OPTIONAL      9 remote bouncer -> 10 peering two masters -> 10a community master
               11 operation (11a OIDC) -> 12 troubleshooting
```

Checklist (section numbers as in the contents above):

- [ ] Prerequisites (1) and building or installing the packages (2)
- [ ] Master configured, initialized and started (3)
- [ ] Admin token, `swarmblockctl` pinned to the CA (4)
- [ ] Zone, policy and enrollment token (5)
- [ ] Client package installed, users and `client.toml` set, scenario package in place (8.0 to 8.2, 8.5)
- [ ] Client enrolled (8.3), client approved on the master (`--expect-address` optional)
- [ ] Enforcer configured, services started, status checked (8.4, 8.6)
- [ ] Optional: remote bouncer (9), peering (10), community master (10a); operation (11)

---

## 1. Prerequisites

- Linux target hosts for master, client and bouncer (x86_64 or aarch64). The client daemon runs
  **only on Linux**.
- systemd (for the bundled units) or Docker/Compose (for master and bouncer only, as images).
- On clients: nftables (default), alternatively iptables+ipset or ufw (experimental).
- For building: Docker (e.g. Colima). **No software is installed on the host**; building and testing
  happen in containers.
- Reachability: clients and bouncers must reach the master on `7443` (data path) and `7444`
  (enrollment); masters must reach each other on `7445` (peering only).

Ports of the master (example configuration):

| Port | Purpose | Who must reach it |
|---|---|---|
| 7443/tcp | gRPC data path (strict mTLS) | Clients, bouncers |
| 7444/tcp | Enrollment | Clients/bouncers (only during enrollment) |
| 8443/tcp | Admin REST API and panel | Admin network only (default: loopback) |
| 7445/tcp | Peer listener (only if `peer_listen` is set) | Peer masters |
| 9464/tcp | Metrics/health | Prometheus (default: loopback) |

Firewall: open 7443/7444 for the client networks; do not expose 8443 and 9464 publicly.

---

## 2. Building

### 2.1 Development image and checks (Makefile)

```sh
make dev-image    # once
make check        # fmt + clippy
make test         # all tests
make images       # Docker images (see 2.3)
```

### 2.2 Release binaries

On a tag `vX.Y.Z`, the CI (`.github/workflows/release.yml`) builds archives for
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (glibc ≥ 2.28) with the binaries
`swarmblock-master`, `swarmblock-client`, `swarmblockctl`, `swarmblock-bouncer`. It builds no
images (see 2.3). To build locally without installing anything on the host, use the dev image (the target
architecture is that of the container; so under Colima/Apple Silicon it is aarch64, and the glibc of the
image is newer than 2.28):

```sh
mkdir -p dist
docker run --rm \
  -v swarmblock-cargo-registry:/usr/local/cargo/registry -v swarmblock-target:/work/target \
  -v "$PWD":/work -v "$PWD/dist":/dist -w /work swarmblock-dev \
  sh -c 'cargo build --release --locked -p swarmblock-master -p swarmblock-client -p swarmblock-cli -p swarmblock-bouncer \
         && cp target/release/swarmblock-master target/release/swarmblock-client \
               target/release/swarmblockctl target/release/swarmblock-bouncer /dist/'
```

(The command is derived from the `RUN` pattern of the Makefile; it is not itself in the Makefile.)
Copy the binaries to `/usr/bin/` on the target hosts (the systemd units expect `swarmblock-master`,
`swarmblock-client` and `swarmblock-bouncer` there).

### 2.3 Docker images

`make images` builds:

| Image | Contents |
|---|---|
| `swarmblock-master:latest` | Master (distroless, user 65532), without panel |
| `swarmblock-master:panel` | Master with panel under `/usr/share/swarmblock/panel` |
| `swarmblock-panel:latest` | Static nginx panel (port 8080) |
| `swarmblock-bouncer:latest` | Remote bouncer |

The Woodpecker pipeline builds the images:

- **Woodpecker** (`.woodpecker/docker-images.yml`, buildx) pushes `swarmblock-master`, `swarmblock-panel` and
  `swarmblock-bouncer` to the Forgejo container registry `git.ar21.de/sebleh/`, for example
  `git.ar21.de/sebleh/swarmblock-master:dev`. On pushes to branch `dev` the tag is `dev` (master with panel:
  `dev-panel`). On `v*` tags the tags are `<version>` and `latest` (master with panel: `<version>-panel` and
  `panel`). Pushes to other branches only build; pull requests never run this pipeline.

There is no image for the client (it needs access to the host firewall and runs as a systemd service).

---

## 3. Set up the master

### 3.1 Directories, user, passphrase

With the bundled systemd unit (`packaging/systemd/swarmblock-master.service`), the master runs as a
`DynamicUser`; state is stored under `/var/lib/swarmblock` (`StateDirectory`), configuration under
`/etc/swarmblock` (`ConfigurationDirectory`).

```sh
sudo install -d -m 0755 /etc/swarmblock
# Keystore passphrase: at least 16 characters, mode 0600, readable by root only
sudo sh -c 'umask 077; head -c 32 /dev/urandom | base64 > /etc/swarmblock/passphrase'
```

The passphrase encrypts the keystore (CA, signing and TLS keys). **Back it up separately from the data
backup**; without it the keystore is unusable. Sources (exactly one):
`[keystore] passphrase_file` (recommended; file mode 0600, owned by root or the master user, not a
symlink) or the environment variable `SWARMBLOCK_KEYSTORE_PASSPHRASE` (readable in `/proc/<pid>/environ`,
inherited by child processes, therefore less recommended).

### 3.2 Configuration

Template: copy `crates/swarmblock-master/examples/master.toml` to `/etc/swarmblock/master.toml`. At a
minimum, adjust:

```toml
master_id = "master-1"               # [a-z0-9-]{1,64}; must be unique when peering
data_dir = "/var/lib/swarmblock"
grpc_listen = "0.0.0.0:7443"         # data path
enroll_listen = "0.0.0.0:7444"       # enrollment
admin_listen = "127.0.0.1:8443"      # admin API (default: loopback)
enroll_public_endpoint = "master.example.com:7444"   # is in the token; reachable by clients
server_names = ["master.example.com", "192.0.2.10"]  # DNS/IP in the server certificate

[keystore]
# With a systemd credential: fixed path (the configuration does not expand variables).
passphrase_file = "/run/credentials/swarmblock-master.service/keystore_passphrase"
```

Other important keys (all from `examples/master.toml`; they can be overridden via environment variables
with the prefix `SWARMBLOCK_`, using `__` for nesting):

| Key | Meaning |
|---|---|
| `admin_allowed_networks` | A non-loopback `admin_listen` is only allowed if the address lies in this range (otherwise startup error) |
| `admin_allowed_origins` | allowed `Origin` values of write requests (required for the panel) |
| `admin_trusted_proxies` | reverse proxies (CIDR) whose `X-Forwarded-For` is evaluated |
| `admin_allowed_sources` | allowed real client IPs of the admin API (otherwise 403); default: loopback + `admin_allowed_networks` |
| `admin_panel_dir` | directory of the web panel; the master serves it under `/` |
| `metrics_listen`, `metrics_token_file` | metrics/health; non-loopback only with a token file and an entry in `admin_allowed_networks` |
| `peer_listen`, `[peer]` | peering (see [Section 10](#10-peering-two-masters)) |
| `cert_validity_client` | validity of issued client/bouncer certificates (default 7d, allowed 1h to 90d) |
| `handshake_timeout`, `max_concurrent_handshakes` | handshake limits |
| `[limits]` | rate limits for enrollment and the admin API |
| `[service]` | zone service: batch and push limits, `blocklist_valid_for`, `snapshot_max_entries`, `manual_max_ttl`, `admin_wide_max_ttl`, intervals, retention, stream limits |
| `[allowlist]` | global and per-zone allowlists (`global`, `[allowlist.zones]`) |

**Own addresses and containers.** The master never blocks the addresses of its own network interfaces and its default gateways; it reads them at startup and every 10 minutes (see [ARCHITECTURE 6.6](ARCHITECTURE.md)). Inside a container, however, the interfaces are those of the container, not of the host, so the master does not know the host's public address. Add that public address yourself to `[allowlist] global` (or to `[allowlist.zones]` for one zone); otherwise a block on it is not refused.

After you create the file, every command checks the configuration; syntax errors and unknown values lead
to a startup error.

### 3.3 Initialize (once)

`init` creates the data directory, the database (`master.db`), the CA, the signing and TLS keys, and the
zone `default`. It must run as the same user that will later run the master, and it must have access to
the passphrase:

```sh
# systemd variant (same credential and user environment as the service)
sudo systemd-run --pty --wait --collect \
  -p DynamicUser=yes -p StateDirectory=swarmblock -p StateDirectoryMode=0700 \
  -p ConfigurationDirectory=swarmblock -p UMask=0077 \
  -p LoadCredential=keystore_passphrase:/etc/swarmblock/passphrase \
  /usr/bin/swarmblock-master init --config /etc/swarmblock/master.toml

# Docker Compose variant (see 3.5)
docker compose run --rm master init --config /etc/swarmblock/master.toml
```

Output (on stderr): master ID, zone `default`, **CA fingerprint** and master key ID. Note them down for
later comparison. If `init` was aborted, `data_dir/.init-incomplete` remains; `init --force-cleanup`
removes the database and keystore entries and starts over.

The `systemd-run` properties above must match the unit (`DynamicUser` assigns the `StateDirectory` a fixed
UID mapping; the UID stays consistent across calls with the same directory). If that seems too fragile to
you, use a fixed system user instead (`User=` instead of `DynamicUser=` in a drop-in), and call `init` as
this user with `SWARMBLOCK_KEYSTORE_PASSPHRASE` set or `passphrase_file` configured. *(This `init`
invocation has not been tested in practice; the unit itself recommends "as the same user, e.g. systemd-run
with the same credentials".)*

### 3.4 Start (systemd)

```sh
sudo install -m 0644 packaging/systemd/swarmblock-master.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-master
sudo systemctl status swarmblock-master
journalctl -u swarmblock-master -f
```

The unit sets `LoadCredential=keystore_passphrase:/etc/swarmblock/passphrase`, no capabilities (all ports
are above 1024), and a hardened sandbox profile. On startup, `run` re-issues an older server certificate
(`serverAuth` only) with `serverAuth` + `clientAuth` where necessary (audit `master.server_cert_reissued`).

### 3.5 Start (Docker Compose)

Instructions and comments are in `packaging/docker-compose.yml` and `packaging/README.md`:

1. Build the images (`make images`), or pull them from a registry (see 2.3) and set `MASTER_IMAGE`. The
   compose file uses the local names `swarmblock-master:latest` and `swarmblock-panel:latest` by default.
2. Create `./config/master.toml` (template: the example) with `data_dir = "/var/lib/swarmblock"` and, in
   the `[keystore]` section, `passphrase_file = "/run/secrets/keystore_passphrase"` (remove
   `passphrase_env`).
3. Store the passphrase as a Docker secret (owner UID 65532):
   ```sh
   install -d -m 0700 -o 65532 secrets
   install -m 0600 -o 65532 /dev/null secrets/keystore_passphrase   # then enter the passphrase (>= 16 characters)
   ```
4. Initialize once and start:
   ```sh
   docker compose run --rm master init --config /etc/swarmblock/master.toml
   docker compose up -d
   ```

The Compose file publishes `7443` and `7444` as well as the admin API, which is bound only to
`127.0.0.1:8443`. The Compose file is in `packaging/`; the relative paths (`./config`, `./secrets`) refer
to this directory.

---

### 3.6 Known services (CDN, crawler and root server lists)

Optional. Without `[[known_services]]` nothing is downloaded. Each entry names a list that the master downloads
from the vendor over HTTPS. The addresses in such a list are never blocked (ADR-0016). The entries are set in
`master.toml`; `examples/master.toml` has a commented example.

```toml
[[known_services]]
name = "cloudflare"          # [a-z0-9-], at most 48 characters, unique
urls = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"]   # 1 to 4 https URLs
scope = "global"             # "global": allowlist of all zones; "community": community allowlist
```

How it works:

- The lists are downloaded at startup and then every 24 hours, in the background. Only `https` with certificate
  verification, no redirects, no proxy, and only public addresses. At most 1 MiB per URL. All URLs of a service
  must succeed. Otherwise the last adopted state stays in force, the failure is logged and counted, and at most one
  alarm per day (`alarm.known_service_failed`) is written while it lasts.
- Every network must be canonical, public and not wider than /8 (IPv4) or /19 (IPv6). One bad entry rejects the
  whole download. Adjacent and contained networks are merged.
- The first download of a service waits for confirmation (`alarm.known_service_pending`); nothing is in force
  before. Later, a change is large if more than 20 % of the entries, or of the covered address space of one address
  family, differ from the last list you confirmed. A large change waits for confirmation too. A smaller change is
  adopted at once and audited (`known_service.adopt`). Because every change is measured against the confirmed list,
  small changes cannot add up unnoticed: the total drift stays within 20 % until you confirm again (ADR-0016, amended
  2026-12-22).
- An adoption works like an allowlist change: existing blocks on the affected addresses are adjusted, and the
  clients get a new version of the allowlist.
- The entries stay apart from your own allowlist. `swarmblockctl allowlist get` and `GET /api/v1/allowlist/global`
  show only the entries you maintain.
- The global list of a zone (your entries plus the known-service entries) must stay within 2,000 entries, the limit
  of the signed list. An adoption that would exceed it is refused with alarm `alarm.known_service_refused`. An
  allowlist change through the API that would exceed it is refused with HTTP 422, and nothing is stored.
- A service that is removed from `master.toml` leaves the allowlist at the next start.
- Downgrade: once a list was stored, the master does not start with version 0.1.1 or older, because those versions
  refuse the stored `known:` allowlist rows. To run the older version anyway, stop the master, back up the database,
  and remove the known-service rows from the SQLite database: `DELETE FROM allowlists WHERE scope GLOB 'known:*';` and
  `DELETE FROM master_state WHERE key GLOB 'known_service:*';`. The lists are then no longer in force; a later start
  with this version downloads them again and waits for confirmation.
- `scope = "community"` feeds the community allowlist of the community role (section 10a).

Confirming a pending state:

```sh
swarmblockctl known-service list                              # state, pending difference, hash
swarmblockctl known-service confirm cloudflare --hash <hash>  # needs admin with scope master
```

In the panel, page *Allowlists*, section *Bekannte Dienste*, button *Übernehmen*, then *Ja, übernehmen*. The
confirmation is refused (HTTP 409) if the pending state changed since you reviewed it. Then review the list again.

Verified sources (GET requests on 2026-12-22; the counts are after merging, computed with the rules above; they
change with the vendors):

| Name | Scope | URL | Format | Entries |
|---|---|---|---|---|
| `cloudflare` | global | `https://www.cloudflare.com/ips-v4`, `https://www.cloudflare.com/ips-v6` | text, one network per line | 22 (15 IPv4, 7 IPv6) |
| `fastly` | global | `https://api.fastly.com/public-ip-list` | JSON | 24 (21 IPv4, 3 IPv6) |
| `google-crawlers` | global | `https://developers.google.com/static/crawling/ipranges/common-crawlers.json`, `https://developers.google.com/static/crawling/ipranges/special-crawlers.json` | JSON | 95 (589 before merging) |
| `bing` | global | `https://www.bing.com/toolbox/bingbot.json` | JSON | 29 (IPv4) |
| `root-hints` | community | `https://www.internic.net/domain/named.root` (IANA root hints) | text; the addresses of the root servers are taken | 26 (13 IPv4, 13 IPv6) |

Notes: the Google address `developers.google.com/search/apis/ipranges/...` redirects to the `static` path; the
master does not follow redirects, so use the `static` URLs. The four global sources together have 170 entries.
AWS and other large lists are not listed (not verified against the 1 MiB limit).

Limits: there is no reverse/forward DNS check of crawlers (see STATUS, section 3). The 20 % threshold is fixed. The
lists are not signed by the vendors; their integrity rests on HTTPS with certificate verification and on the checks
above. The metric `swarmblock_known_service_fetches_total{service, result}` counts the downloads per service.

## 4. Admin access (API token, ctl, panel)

### 4.1 Create an API token (locally on the master host)

```sh
swarmblock-master api-token create --config /etc/swarmblock/master.toml \
  --name admin --role admin --scope master --ttl 30d
```

- `--name`: `[a-z0-9][a-z0-9._-]{0,63}` (appears in the audit log).
- `--role`: `viewer`, `operator` or `admin`.
- `--scope`: `master` or `zone:<id>`.
- `--ttl`: at most `365d`.

The token (`swbt1.…`) is printed to stdout **only once**. Save it in a file with mode 0600 (the CLI rejects
token files that are readable by group or others).

```sh
install -d -m 0700 ~/.config/swarmblock
( umask 077; swarmblock-master api-token create ... > ~/.config/swarmblock/token )
```

### 4.2 Export the CA and configure `swarmblockctl`

`swarmblockctl` pins the master CA (TLS 1.3, X25519MLKEM768 only). Export on the master host:

```sh
swarmblock-master ca-export --config /etc/swarmblock/master.toml > master-ca.pem
```

Copy the file to the admin machine and check its fingerprint against the output of `init`. Configuration
file `~/.config/swarmblock/ctl.toml` (default path; keys: `url`, `ca`, `token_file`):

```toml
url = "https://master.example.com:8443"
ca = "~/.config/swarmblock/master-ca.pem"
token_file = "~/.config/swarmblock/token"
```

The URL must use a name that is contained in the server certificate (`server_names`) and must be
reachable from the admin machine; `admin_listen` and `admin_allowed_networks` must allow this.
Alternatively, use options: `--url`, `--ca`, `--token-file`, `--token-stdin`, `--config`; or the
environment variable `SWARMBLOCK_TOKEN`. Output as JSON with `--json`.

Test:

```sh
swarmblockctl zone list
```

### 4.3 Panel users with password and TOTP

```sh
swarmblock-master user create --config /etc/swarmblock/master.toml \
  --name alice --role admin --scope master
```

The password (at least 12 characters) is requested twice at the terminal, without echo; otherwise it is
read as one line from stdin. The TOTP secret is printed to stdout **once**, as an `otpauth://` URI and in
Base32; add it to an authenticator app. Further commands: `user reset-totp --name …` (ends all sessions),
`user disable --name … [--force]` (the last active `admin@master` can only be disabled with `--force`).

Through the admin API or CLI (as `admin@master`): `swarmblockctl user create --name … --role … --scope …
--password-file <file|->`, and `user list | delete | disable | enable`.

---

## 5. Zone, policy, enrollment token

`init` has already created the zone `default`. Further zones:

```sh
swarmblockctl zone list
swarmblockctl zone create kunde-a                      # default policy
swarmblockctl zone create kunde-b --policy policy.json # own policy (JSON)
swarmblockctl zone policy get kunde-a > policy.json
swarmblockctl zone policy set kunde-a policy.json
```

The policy is a JSON object (unknown fields are rejected). It includes, among others, `t_local`, `k_tiers`,
`k_hysteresis`, `window_secs`, `per_client_cap`, `scenarios` (weight, `half_life_secs`, `block_scope`),
`ttl_base_secs`, `ttl_max_secs`, `backoff_factor`, `trust`, and `peer` (quorum at peer level). Start from
the output of `zone policy get`. The default policy contains the scenarios `ssh-bruteforce` and
`http-exploit`; the scenario names in signals must appear in the zone's policy.

### Single-client mode (`allow_single_client`)

By default, a key must reach the score threshold `t_local` and the zone's level `k`; with the default
values, a single client is not enough for this. For zones with exactly one host, the switch
`allow_single_client` can be set: then a single client alone may trigger a block decision. The switch is
set per zone and defaults to `false`; existing policies without the field stay unchanged.

Required values: `max_trust * per_client_cap` must yield at least `t_local`. Otherwise the master rejects
the policy, because the switch would then have no effect. The error message names which value must be
raised (`per_client_cap`, `max_trust`) or lowered (`t_local`). The coupling
`peer.aggregate_max_score + max_trust * per_client_cap < t_local` that otherwise applies is dropped in this
mode. In this mode, signals from other masters never count toward the zone's score, not even with several
local clients. A foreign signal thus never replaces local evidence.

Example (default values for `t_local` 3.0 and `max_trust` 0.9, `per_client_cap` raised to 4.0, so
0.9 × 4.0 = 3.6 ≥ 3.0):

```json
{
  "allow_single_client": true,
  "t_local": 3.0,
  "max_trust": 0.9,
  "per_client_cap": 4.0
}
```

The k levels apply unchanged. With fewer than 5 active clients, `k = 1`, so individual clients trigger on
their own. If the zone grows into a level with `k >= 2` (from 5 active clients in the default policy),
individual clients no longer trigger anything; the switch then no longer takes effect by itself. Such
single-client decisions are not `shareable` and never leave the zone.

The switch lowers protection: a compromised or misconfigured client can trigger blocks on its own. Use it
only for setups with a single host.

**Note for test setups:** with the default values, a fresh zone practically never blocks. New clients
start with trust 0.1 and therefore contribute at most 0.2; the threshold is 3.0. For a test, set
`trust.initial_trust` in the zone policy (for example 0.9; it must be ≤ `max_trust`) **before** the clients
are enrolled and approved. When a new client is approved (`approve`), the master sets its starting trust to
the zone's value, provided the client's trust is still 0; bouncers are not affected. A later change does not
affect clients that have already been approved. With these values, two clients that report the same IP
should reach 2 × (0.9 × 2.0) = 3.6 ≥ 3.0 (cap `per_client_cap` = 2.0 as default); the actual contribution
depends on the signals.

**Starting trust per client:** an administrator can give a single client a higher starting trust when
approving it, instead of the zone's `initial_trust` (the `trust` field of the approve request, or
`client approve --trust`, see the client approval section). The value must be greater than 0 and at most
`max_trust`; it replaces the client's current trust. This is reasonable for a host that you operate and fully
trust and that should count more from the start, for example a server of your own in a zone with one host.
Such a client carries more weight from the beginning, so a compromised client does more harm until it is
detected and suspended. Keep the zone default otherwise.

Allowlists:

```sh
printf '203.0.113.0/24\n' > allow.txt
swarmblockctl allowlist set allow.txt                  # global
swarmblockctl allowlist set --zone kunde-a allow.txt   # per zone
swarmblockctl allowlist get --zone kunde-a
```

The master never blocks: the admin and management networks (`admin_allowed_networks`,
`admin_allowed_sources`; a wildcard `/0` does not count), the addresses of the configured peers and
community masters, and the addresses of the zone's active own clients. Automatic and incoming decisions
that hit such addresses are discarded. Manual blocks are cut out around these areas; the response names
the cut-out areas (`cut_out`), and if nothing remains, the request is rejected with 422. Peer hostnames are
re-resolved at startup, on changes, and every 10 minutes; if a resolution fails, the last known addresses
continue to apply. If a client address no longer fits into the address table (100,000 entries), that client
is not protected; the master reports this as an alarm, at most once per minute.

After a change to the allowlist, the master adjusts the existing active blocks in the changed scope:
decisions that are fully covered are revoked; partially overlapping ones are replaced by the remaining
subnets (if that yields more parts than `max_block_parts`, they are revoked as well). Decisions from peer or
community sources are always revoked completely. The response of `PUT /allowlist` gives the number of
revoked (`decisions_revoked`) and replaced (`decisions_cut`) decisions; `decisions_failed` counts decisions left unchanged because their revocation or replacement could not be stored.

Enrollment token (single use, bound to zone and kind):

```sh
swarmblockctl token create --zone default --kind client --ttl 15m > client.token
# or directly on the master host:
swarmblock-master token create --config /etc/swarmblock/master.toml --zone default --kind client --ttl 15m
```

`--kind` is `client` or `bouncer`. Transfer the token to the target host **out-of-band** (it contains the
pins of the CA and the master key). Stdout contains only the token.

---

## 6. Web panel

The panel is a static SPA (`web/`) that talks only to `/api/v1` on the same origin (details and
reverse-proxy examples: [web/README.md](../../web/README.md)). A panel user (4.3) is required. The session
cookie `__Host-swb_session` requires HTTPS.

### Variant A (recommended): the master serves the panel itself

1. Build and provide the panel: `make web` (creates `web/dist`), or the image `swarmblock-master:panel`
   (contains the panel under `/usr/share/swarmblock/panel`).
2. In `master.toml`:
   ```toml
   admin_panel_dir = "/usr/share/swarmblock/panel"      # or path to web/dist
   admin_listen = "0.0.0.0:8443"                        # or admin address
   admin_allowed_networks = ["10.0.0.0/24"]             # required for non-loopback
   admin_allowed_origins = ["https://master.example.com:8443"]  # origin = the admin API itself
   ```
   Without a matching entry in `admin_allowed_origins`, the master rejects logins and write requests with 403.
3. Open `https://master.example.com:8443/`. The browser must trust the master CA (`ca-export`) (import it
   into the browser or operating system), because the server certificate comes from the internal CA.
4. Compose: `MASTER_IMAGE=swarmblock-master:panel docker compose up -d` (inside the container, the source is
   not loopback: set `admin_allowed_networks` to the Docker network).

### Variant B: nginx/Caddy as a reverse proxy

Panel and API must share the same origin (no CORS exceptions). The proxy serves `dist/` and forwards
`/api/v1` to the master (TLS; verify the certificate against the master CA). Complete Caddy and nginx
examples, including security headers: `web/README.md`. In `master.toml`:

```toml
admin_trusted_proxies = ["10.0.0.5/32"]                 # IP of the proxy (for the real client IP)
admin_allowed_origins = ["https://panel.example.org"]   # exactly the origin of the panel
```

For the bundled nginx image: `docker compose --profile nginx-panel up -d` (port 8080 only on loopback; put
a TLS reverse proxy in front of it). `X-Forwarded-For` is only evaluated if the direct peer is listed in
`admin_trusted_proxies`.

---

## 7. Dry run during the introduction phase

We recommend running new zones and clients in dry run first, checking the signals and decisions for
plausibility, and only then switching them to live. The levels are combined with **OR**: dry run is active
when at least one level has it switched on (how it works: [ARCHITECTURE 6.5](ARCHITECTURE.md#65-dry-run));
as long as a client has not yet accepted a control frame from the master, it is fail-safe in dry run.

| Level | Command | Who may |
|---|---|---|
| Master (all zones) | `swarmblockctl master dry-run on --until 24h` | `admin@master` |
| Zone | `swarmblockctl zone dry-run <zone> on --until 24h` | `admin` (zone or master) |
| Client/bouncer | `swarmblockctl client dry-run --zone <zone> <client-id> on --until 2h` | `admin` |
| Local (client) | `dry_run = true` in `enforcer.toml` (root only) | root |
| Local (bouncer) | `dry_run = true` in `bouncer.toml` | root/operator |

`on|off`; `--until <duration>` sets an expiry from now (`s`, `m`, `h`, `d`). The enforcer can additionally cap
the duration with `dry_run_max_secs`. Every change is recorded in the audit log. The status is shown in the
panel („Master-Dry-Run“ (master dry run)), in the API, and in the metric `swarmblock_dry_run_active`.

In dry run, no new blocks are set (including no local immediate blocks); existing blocks expire via their
TTL, and removals continue. When dry run is switched off, the enforcer sets the target set as an initial
reconciliation.

---

## 8. Set up the client

On every Linux host to be protected. Order: user → configuration → scenario package → `enroll` → approval
→ enforcer configuration → start services.

### 8.0 Installation as a package (recommended)

The `swarmblock-client` package (`.deb` and `.rpm`, x86_64 and aarch64) contains the program
`/usr/bin/swarmblock-client`, the three units, the sysusers.d and tmpfiles.d files, and example
configurations under `/usr/share/doc/swarmblock-client/examples/`. It creates **no** configuration and
starts **no** services.

The packages are in the package registry of the Forgejo server. Replace the placeholders: `<forgejo-host>`
(server) and `<owner>` (owner of the repository).

Debian/Ubuntu (apt):

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://<forgejo-host>/api/packages/<owner>/debian/repository.key \
     -o /etc/apt/keyrings/forgejo-<owner>.asc
echo "deb [signed-by=/etc/apt/keyrings/forgejo-<owner>.asc] https://<forgejo-host>/api/packages/<owner>/debian stable main" \
     | sudo tee /etc/apt/sources.list.d/forgejo-<owner>.list
sudo apt-get update
sudo apt-get install swarmblock-client
```

RHEL/Rocky/Fedora (dnf) — verified on a live Forgejo 17 server:

```sh
sudo tee /etc/yum.repos.d/swarmblock.repo >/dev/null <<'EOF'
[swarmblock]
name=swarmblock
baseurl=https://<forgejo-host>/api/packages/<owner>/rpm
enabled=1
gpgcheck=0
repo_gpgcheck=1
gpgkey=https://<forgejo-host>/api/packages/<owner>/rpm/repository.key
EOF
sudo dnf install swarmblock-client
```

- Forgejo serves a repo file at `https://<forgejo-host>/api/packages/<owner>/rpm.repo` with
  `baseurl=…/rpm`, `gpgcheck=1` and `gpgkey=…/rpm/repository.key`; the key URL exists. The packages of this
  project are **not signed** (`build.sh` does not call `rpmsign`). With `gpgcheck=1` from the generated file,
  dnf would therefore reject them. The file above takes over `baseurl` and `gpgkey` and sets `gpgcheck=0`.
- Forgejo signs the repository metadata. The metadata contains the checksum of every package, so the packages
  are still verified; this is the same principle as with apt. `gpgcheck=0` and `repo_gpgcheck=1` must never be
  off at the same time.
- The signature check of the repository metadata has not yet been tested with a published package.
  Package signing (`rpmsign`) is not yet set up in the project.

For a private repository, apt and dnf each need credentials. They belong in the source file (apt) or in the repo
file you write yourself (dnf). Never type them into a command, so that they do not end up in the shell history. The
file in `/etc/yum.repos.d/` is readable by all users by default; if it contains a token, limit it with `chmod 600`.
The format of the credentials in the URL is not verified in this guide; take it from the Forgejo documentation (RPM registry). For apt, the format of the credentials has not
been verified; `repository.key` and the source line above come from the Forgejo documentation (Debian
registry).

Update: `sudo apt-get upgrade swarmblock-client` or `sudo dnf upgrade swarmblock-client`. Running services are
restarted in the process; stopped services stay stopped.

Remove: `sudo apt-get remove swarmblock-client` or `sudo dnf remove swarmblock-client`. This stops and disables
the services. `/etc/swarmblock` (configuration and keys) and the state directories `/var/lib/swarmblock*` are
kept, as are the users.

After installation, follow steps 8.2 to 8.6: configuration (templates in
`/usr/share/doc/swarmblock-client/examples/`), enrollment (8.3), enforcer configuration (8.4), scenario package
(8.5), then `sudo systemctl enable --now swarmblock-enforcer swarmblockd` (8.6).

Section 8.1 describes the manual installation for those who do not use the package. Package users skip 8.1 and continue with the steps listed above, starting with the configuration (8.2) and enrollment (8.3).

### 8.1 Installation and users (manual)

```sh
sudo install -m 0755 swarmblock-client /usr/bin/swarmblock-client
sudo groupadd --system swarmblock
sudo useradd --system --gid swarmblock --no-create-home --shell /usr/sbin/nologin swarmblock
sudo useradd --system --gid swarmblock --no-create-home --shell /usr/sbin/nologin swarmblock-enforcer
sudo install -d -m 0755 -o root -g root /etc/swarmblock
sudo install -m 0644 crates/swarmblock-client/packaging/systemd/swarmblockd.service \
                     crates/swarmblock-client/packaging/systemd/swarmblock-enforcer.service /etc/systemd/system/
```

(The units expect the users `swarmblock` (daemon) and `swarmblock-enforcer`, group `swarmblock`;
`swarmblock-enforcer` can alternatively be replaced by `User=root`. With a manual installation, the files
`packaging/sysusers.d/swarmblock.conf` and `packaging/tmpfiles.d/swarmblock.conf` belong in
`/usr/lib/sysusers.d/` and `/usr/lib/tmpfiles.d/` respectively (see `packaging/README.md`); the package from
8.0 installs them automatically.) For the Docker reader (only if Docker container logs are read), the unit
`swarmblock-docker-reader.service` gets the group `docker` at runtime (`SupplementaryGroups=docker`), only
while the reader runs; no permanent membership is made (no `usermod -aG docker`). Docker must therefore be
installed (so that the group `docker` exists) before the reader is started; otherwise systemd cannot resolve
the supplementary group and the reader fails to start (status 216/GROUP). The daemon user
needs read permission on the logs; the unit sets `SupplementaryGroups=systemd-journal adm`.

### 8.2 `client.toml`

Template: `crates/swarmblock-client/examples/client.toml` → `/etc/swarmblock/client.toml`:

```toml
state_dir = "/var/lib/swarmblock"
master_key_file = "/etc/swarmblock/master.pub"        # written by enrollment (owned by root)
scenario_package = "/etc/swarmblock/scenarios.pkg"    # signed scenario package (8.5)
enforcer_socket = "/run/swarmblock/enforcer.sock"
allowlist = ["192.0.2.0/24"]                          # local: never signals/blocks
trusted_proxies = []                                  # for X-Forwarded-For
batch_interval_secs = 2                               # 1..5
batch_max = 100                                       # 1..500

[master]
url = "http://master.example.com:7443"   # scheme always http:// (TLS is handled by the connector)
addr = "master.example.com:7443"         # host = TLS server name (must be listed in server_names)
reconnect_min_secs = 1
reconnect_max_secs = 60
heartbeat_interval_secs = 30
renew_remaining_fraction = 0.3333        # renew the certificate when less than this fraction of its lifetime remains

[sources]
files = ["/var/log/auth.log", "/var/log/nginx/access.log"]   # absolute paths
journald_units = ["sshd"]
journalctl_path = "/usr/bin/journalctl"                      # absolute

# optional, TCP only
# [sources.syslog]
# listen = "0.0.0.0:6514"
# allowed_senders = ["198.51.100.10"]      # must not be empty; without TLS files the receiver runs in plaintext (reduced trust)
# tls_cert_file = "/etc/swarmblock/syslog.crt"   # TLS 1.3 only; certificate and key together
# tls_key_file = "/etc/swarmblock/syslog.key"
# tls_client_ca_file = "/etc/swarmblock/syslog-senders-ca.pem"  # optional: mTLS; senders with a client certificate get trust SyslogTls
# tls_pq_only = false                      # true: only X25519MLKEM768 as key exchange (default: X25519MLKEM768 and X25519)

[immediate]            # local immediate blocks (only scenarios with unambiguous = true)
ttl_secs = 3600
limit = 3
period_secs = 3600
```

The local dry-run switch belongs in the enforcer configuration, not here.

Syslog TLS: `tls_pq_only = true` allows only the key exchange X25519MLKEM768 (post-quantum) at the receiver;
senders without this key exchange then cannot connect. rsyslog for TLS with X25519MLKEM768 requires
OpenSSL >= 3.5.

Directory permissions: `/etc/swarmblock` must be owned by root and must not be writable by group or others.
The state directory (`state_dir`) contains `state.db` and `keys/` (files 0600, directory 0700) and must belong
to the daemon user. `enroll` runs as root; the code does not run `chown`. With the unit, systemd
(`StateDirectory=swarmblock`) creates the directory for the user `swarmblock`; if files belong to root after
`enroll`, run `sudo chown -R swarmblock:swarmblock /var/lib/swarmblock` once (`master.pub` stays owned by
root). *(The sequence enroll-as-root → service-as-swarmblock has not been tested in practice.)*

### 8.3 Enrollment

On the host as **root** (so that `master.pub` is owned by root, which the enforcer requires):

```sh
sudo swarmblock-client enroll --config /etc/swarmblock/client.toml --token-file client.token
# or token from stdin:  ... --token-file -
```

The token is never accepted as an argument. Output: `enrolled as client <client-id> in zone <zone>;
waiting for approval by an administrator`. **Note the client ID** (for `enforcer.toml`). Afterwards the client
is `pending`.

Approval on the admin machine:

```sh
swarmblockctl client list --zone default
swarmblockctl client approve --zone default <client-id>
```

Optionally, the approval can set a higher starting trust for this client: `client approve --zone default --trust 0.5 <client-id>`.
The value must be greater than 0 and at most the zone's `max_trust`, and it needs the admin role (an operator gets
403 with `--trust`). Without it the zone's `trust.initial_trust` applies. Use a higher value only for a host you
control and fully trust (for example your own server in a zone with one host): the client carries more weight from
the first signal on, so a compromised client does more harm until it is detected and suspended. The API equivalent is
the optional `trust` field in the body of `POST /api/v1/zones/{zone}/clients/{client}/approve`. With `--expect-address 203.0.113.7` (API: `expected_address` in the same body) the approval is refused with 409 and the client stays pending if its current address is not the one reviewed. Without it, the approval confirms whatever address the client has at that moment.

Further commands: `client suspend`, `client unsuspend`, `client remove`, `client dry-run` (each with `--zone <zone> <client-id>`).

`client unsuspend` lifts a suspension (409 if the client is not suspended). The client returns to `pending`, keeps its key and trust, and must be approved again with `client approve`, including the address check. The address remembered before the suspension is forgotten: an approval confirms only an address seen since then. Until the client connects again, `--expect-address` is refused and a plain approval confirms no address; `protect-address` confirms it later. The API is `POST /api/v1/zones/{zone}/clients/{client}/unsuspend`; the panel shows the button *Entsperren* for suspended clients, with the usual two-step confirmation.

#### Confirming a changed client address

A client that connects from a new address (a proxy, a changed IPv6 address) does not lift existing blocks. The new
address only protects blocks created from then on. If active blocks of the zone cover the new address, the master
writes the audit alarm `alarm.client_address_changed` and the client list shows that the address changed and that the
existing blocks remain. Confirm the address only after checking that it really belongs to this client:

```sh
swarmblockctl client protect-address --zone default --address 203.0.113.9 <client-id>
```

The panel offers the same as the button „Adresse bestätigen“ (confirm address) in the client list (shown only while the alarm is open).
The API equivalent is `POST /api/v1/zones/{zone}/clients/{client}/protect-address` with the body `{"address": "203.0.113.9"}`.
The role is `operator`, the same as for approving clients and changing zone allowlists. The address must be the client's
current address; if the client has moved again, the call fails with 409, so read the current address and confirm again.
Covered blocks are then cut around the address or withdrawn, and the revocations go to the peers.
Before confirming, the panel shows the address confirmed so far (if any) and the number of blocks that cover the address.
The confirmation protects only while the client is at that address: if the client moves away, its blocks there are no
longer protected, and they are protected again when the client returns. Checks of changed addresses run at most every
10 minutes per client, and the audit entry is written at most once per hour per client. A return to the confirmed address cuts the blocks that cover it again automatically, under the same rate limit. Addresses skipped by the rate limit are checked at the next check after the interval; this memory is not carried over a restart.

### 8.4 Enforcer configuration `/etc/swarmblock/enforcer.toml`

The enforcer rejects the file if it is a symlink, writable by group or others, not owned by root or by the
enforcer user, or owned by the daemon user (`chown root:root`, mode 0644). Unknown keys are rejected.

```toml
zone_id = "default"                                   # required
client_id = "<client-id from enroll>"                 # required
master_public_key_file = "/etc/swarmblock/master.pub" # required (owned by root)
master_endpoints = ["192.0.2.10:7443"]                # required, at least one IP (never-block set)
allowlist = ["192.0.2.0/24"]
backend = "nftables"          # nftables (default) | iptables | ufw (experimental)
dry_run = true                # local switch; recommended for the introduction phase
# dry_run_max_secs = 86400
# state_dir = "/var/lib/swarmblock-enforcer"          # rollback protection (default)

[ipc]
peer_uid = 998                # UID of the user "swarmblock" (id -u swarmblock)
# peer_gid = 998
# socket_path = "/run/swarmblock/enforcer.sock"       # default

[limits]                      # optional, default values
# max_set_entries = 100000
# max_decisions = 100000
# max_parts = 4096
# max_wide_blocks = 16

[immediate]                   # optional: caps for immediate blocks
# max_ttl_secs = 3600
# rate_limit = 20
# rate_period_secs = 60
# max_active = 1000

# [binaries]                  # absolute paths; default: /usr/sbin/nft, ipset, iptables, ip6tables, ufw
```

Further optional keys: `dry_run_alarm_interval_secs`, `master_silence_secs`, `tick_secs`,
`protect_refresh_secs`. `master_endpoints` accepts **only IP literals** (no hostname): the enforcer has no
DNS, so a hostname is a configuration error. The client daemon resolves the master hostname from
`client.toml` (`master.addr`), reports the addresses to the enforcer at startup and retries every 10 seconds
until the enforcer accepts them; after that it reports every 10 minutes. After a failed attempt (for example
during an enforcer restart) it retries after 10 seconds. The enforcer protects the addresses automatically
and keeps them in memory only. If the resolution fails, the enforcer keeps the last reported set. With `backend = "ufw"`, `limits.max_set_entries` must be at most 1000 (`MAX_ENTRIES` in `enforcer/ufw.rs`); the default of 100000 is rejected by the configuration check. With iptables/ipset or ufw,
adjustments to the systemd unit are required (see the comments at the end of `swarmblock-enforcer.service`;
ufw is not supported with the hardened profile).

### 8.5 Scenario package

`scenario_package` is a protobuf-encoded `Signed` whose payload is a TOML file with scenarios, and which must
be signed in hybrid form (Ed25519 + ML-DSA-65, context `swarmblock-scenario-set-v1`) by the **master signing
key**. The daemon checks size (max. 1 MiB), key ID, signature, content and version monotonicity, and aborts at
startup if the file is missing or invalid.

Create and sign the package on the master host. The standard scenarios are in `scenarios/default.toml`
(the input contains only `[[scenario]]` tables; `version` and `issued_at` are set by the tool):

```sh
# Validate with the client rules, sign with the master key, write atomically
swarmblock-master scenario sign --config /etc/swarmblock/master.toml \
    --input scenarios/default.toml --output scenarios.pkg [--version N]

# Check the package like the client does
swarmblock-master scenario verify --config /etc/swarmblock/master.toml --input scenarios.pkg
```

`--version` defaults to the current Unix time; clients reject versions below the last accepted one.
Copy the package manually to the client host, to the path configured as `scenario_package` in `client.toml`
(for example `/etc/swarmblock/scenarios.pkg`). The daemon reloads it on `SIGHUP` or when the file changes.

The TOML format (fields `version`, `issued_at`, `[[scenario]]` with `name`, `description`, `sources`, `patterns`,
`ip_field_trust`, `transport`, `requires_tcp_handshake`, `protocol`, `xff`, `threshold`, `window_secs`,
`distinct_users`, `distinct_paths`, `severity`, `unambiguous`, `ipv6_scope`) is documented in the header of
`crates/swarmblock-client/src/scenario.rs` and in [scenarios/README.md](../../scenarios/README.md). An unsigned
local file is accepted only via `allow_unsigned_local_scenarios`, which is **not** provided for in the client
configuration (it exists only as an API parameter).

### 8.6 Start and check the services

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now swarmblock-enforcer swarmblockd
systemctl status swarmblock-enforcer swarmblockd
journalctl -u swarmblock-enforcer -u swarmblockd -f
```

The daemon depends on the enforcer via `Requires=`. Check:

```sh
sudo nft list table inet swarmblock          # table swarmblock, sets blocklist_v4/blocklist_v6, chains input/forward
sudo nft list set inet swarmblock blocklist_v4
# iptables backend:  sudo ipset list swarmblock4   (and swarmblock6)
swarmblockctl client list --zone default     # status active, last_seen
swarmblockctl decision list --zone default
```

In dry run, the set stays empty; the periodic dry-run alarm appears in the log. The path can be tested with
`swarmblockctl decision block --zone default 203.0.113.50 --ttl 1h --reason test` (in dry run, the entry appears
in the master, but not in the nft set).

Enforcer status (read only, one request over its local socket):

```sh
sudo -u swarmblock swarmblock-client status --config /etc/swarmblock/client.toml
```

The enforcer admits only its configured peer user (`ipc.peer_uid` in `enforcer.toml`, here the service user
`swarmblock`), so run the command as that user; root is refused as well. `client.toml` must be readable by that
user. Exit code 0 means that the enforcer answered, whatever the alarms say; any other exit code means that it could
not be reached or refused the request, and the message names the user to run it as. `--json` prints the same data as
one JSON object. Example output (counters abridged):

```text
backend: nftables
dry run: inactive
dry run sources: none
alarms: none
blocklist state: valid
blocklist version: 42
local immediate blocks: 0
protected entries: 17
additionally protected master addresses: none
counters:
  immediate_blocked: 0
  immediate_rejected_invalid: 0
  ...
  peers_rejected: 0
```

### 8.7 Enforcer report at the master, and alarms

With every heartbeat, the daemon asks its enforcer for the status and sends a report to the master: counters,
state (backend, dry run, list version, fallback, list expired) and the last 20 cases. The report is sent with the
heartbeat that is sent anyway; no extra requests are made. How it is built: [ARCHITECTURE 2.4](ARCHITECTURE.md#24-enforcer-report-in-the-heartbeat).

Where to see it:

* Panel, page **Clients**, column "Enforcer": one-line summary; expand it for counters, state and the cases.
* CLI: `swarmblockctl client show --zone default <client-id>` (add `--json` for the raw object).
* REST: `GET /api/v1/zones/{zone}/clients`, fields `enforcer_report` and `enforcer_unreachable`.

Only role `operator` and above see the report, the same role that sees the client's address. Viewers get none.

The alarms are audit entries (`alarm.<condition>`, actor `system`) and count in `swarmblock_enforcer_alarms_total`.
Each client raises a given alarm at most once per hour.

| Condition | Meaning | What to check |
|---|---|---|
| `enforcer_unreachable` | The daemon got no status from the enforcer; the heartbeat came without report. | `systemctl status swarmblock-enforcer`, the socket, and the enforcer log. |
| `list_expired_or_fallback` | The signed list has expired, or no valid list has arrived since the start; the blocks of the last valid list are enforced until their own expiry. | The connection to the master, and whether the master issues snapshots. |
| `rejected_entries` | Entries were not enforced at the last reconciliation (sub-prefix budget or limit for broad blocks). | The cases in the panel or CLI; raise `max_parts` or `max_wide_blocks` only after a review. |
| `dry_run_unrequested` | Dry run is active on the client, but the master requests none (no master, zone or client switch is in effect). The start-up wait for the first control frame (`awaiting-control`) does not count. Often a local `dry_run = true` in `enforcer.toml`. | `enforcer.toml`. If live enforcement is intended, remove the local switch and restart the enforcer. |
| `enforcer_awaiting_control` | The client has been in fail-safe dry run without a control frame (`awaiting-control`) for more than 15 minutes, counted from the first report that showed it. | The client's connection to the master and its log. |
| `enforcer_report_invalid` | The master dropped five reports in a row from the client. | `swarmblock_enforcer_reports_dropped_total{reason}` and the client's log. |

Reports that fail validation are dropped and counted in `swarmblock_enforcer_reports_dropped_total{reason}`
(reasons: `missing`, `backend`, `dry_run_sources`, `too_many_cases`, `kind`, `prefix`, `decision_id`, `time`). The
heartbeat still succeeds. A case with an implausible time is only skipped and counted in
`swarmblock_enforcer_cases_skipped_total`; the rest of the report is kept. A heartbeat request larger than 16 KiB is
rejected before it is decoded, with gRPC status `RESOURCE_EXHAUSTED`, and counted in
`swarmblock_heartbeat_rejected_total{reason="too_large"}`. The master keeps only the latest valid report, in memory:
after a master restart, the panel shows no report until the next heartbeat with one. Suspending or removing a client
drops its report and alarm state.

---

## 9. Remote bouncer

Like a client, the bouncer fetches the blocklist (mTLS, subscribe) and reconciles targets. It runs
unprivileged (user `swarmblock-bouncer`, unit `crates/swarmblock-bouncer/packaging/systemd/swarmblock-bouncer.service`)
or as the image `swarmblock-bouncer`.

1. Create a token: `swarmblockctl token create --zone default --kind bouncer --ttl 15m`.
2. Configuration `/etc/swarmblock/bouncer.toml` (template `crates/swarmblock-bouncer/examples/bouncer.toml`):

```toml
state_dir = "/var/lib/swarmblock-bouncer"
dry_run = false                       # local dry-run switch
allowlist = ["203.0.113.0/24"]        # is never blocked
never_block = ["198.51.100.7"]        # admin networks, master, own egress addresses
sync_interval_secs = 30

[master]
url = "http://master.example.com:7443"
addr = "master.example.com:7443"
```

3. Enrollment (configuration and state belong to the bouncer user; root is not required):

```sh
sudo -u swarmblock-bouncer swarmblock-bouncer enroll --config /etc/swarmblock/bouncer.toml --token-file bouncer.token
swarmblockctl client list --zone default                     # also lists bouncers
swarmblockctl client approve --zone default <bouncer-id>
```

4. Targets (`[[targets]]`, several are possible). Credentials are never in the TOML, but in files (mode 0600)
   that are re-read before each reconciliation:

| `type` | Required keys | Optional | Credential file |
|---|---|---|---|
| `cloudflare` | `name`, `account_id`, `list_id`, `api_token_file` | `max_entries`, `api_base` | API token |
| `aws_waf` | `name`, `region`, `ipset_v4 = { name, id }` | `scope` (default `REGIONAL`), `ipset_v6`, `credentials_file`, `max_entries`, `endpoint`, `take_ownership` | AWS credentials (SigV4) |
| `opnsense` | `name`, `base_url`, `alias`, `api_credentials_file` | `ca_file`, `max_entries` | API key/secret (HTTP Basic) |

Special cases: Cloudflare treats only entries with the comment `swarmblock` as its own; foreign entries are not
touched (only counted). AWS WAF: `UpdateIPSet` replaces the whole set; if it is not empty and was not last
written by the bouncer, the target aborts until `take_ownership = true` is set. OPNsense: the alias must
already exist (host/network); each reconciliation makes at most a limited number of changes.

> **Note:** The target backends (Cloudflare, AWS WAF, OPNsense) are **untested against real APIs** (tests run
> against mock servers). Check them first in a test environment or dry run.

5. Pull endpoint (optional) for reverse proxies/agents:

```toml
[pull]
listen = "0.0.0.0:8443"
cert_file = "/etc/swarmblock/pull.crt.pem"
key_file = "/etc/swarmblock/pull.key.pem"
token_file = "/etc/swarmblock/pull.tokens"   # one bearer token per line, >= 32 characters
allowed_networks = ["10.0.0.0/8"]
rate_limit_per_min = 60
max_connections_per_ip = 16

[metrics]
listen = "127.0.0.1:9199"
```

Endpoints: `GET /v1/snapshot` (signed, protobuf), `GET /v1/deltas?from=N` (signed), `GET /v1/blocklist.txt` (text,
one CIDR per line, unsigned; the consumer trusts the bouncer). Authentication: `Authorization: Bearer <Token>`
from `pull.tokens`. You provide the TLS certificate and key (PEM) yourself.

6. Start: `systemctl enable --now swarmblock-bouncer` or `swarmblock-bouncer run --config … [--reset-rollback-state]`.
   Use `--reset-rollback-state` only deliberately (e.g. after a master reset): it deletes the version file.

---

## 10. Peering two masters

Both masters (A and B) need: a unique `master_id`, `peer_listen` and `[peer] public_endpoint` (and the peer
ports must be reachable from each other):

```toml
peer_listen = "0.0.0.0:7445"

[peer]
public_endpoint = "master-a.example.com:7445"   # goes into the peer offer
# tls_server_name = "master-a.example.com"      # default: first entry from server_names
```

(For further keys of the `[peer]` table, see `examples/master.toml`.) The master certificate needs
`serverAuth` and `clientAuth`; `run` re-issues older certificates itself at the next start.

Procedure (perform on **both** sides, since pinning is bilateral):

1. Export the peer offer (public, not secret):
   ```sh
   swarmblock-master peer export --config /etc/swarmblock/master.toml > offer-a.txt
   ```
   The fingerprints (CA fingerprint, master key ID; certificate fingerprint for information only) are printed
   on stderr.
2. Give the file to the other operator; **compare the fingerprints out-of-band** (phone, Signal, in person).
   This is the only authenticity check.
3. Import on the other master (`admin@master` only), with restrictive defaults (`peer`, `untrusted`, no
   sending, receive `none`), which you open deliberately:
   ```sh
   swarmblockctl peer add offer-a.txt \
     --role peer --trust-level trusted \
     --send-enabled true --receive-mode observe \
     --operator-id betreiber-a \
     --accept-policy accept.json --forward-policy forward.json
   ```
   `accept.json` (acceptance; without an entry, nothing is accepted):
   ```json
   { "scenarios": ["ssh-bruteforce"], "max_ttl_secs": 86400, "min_score": 0.0,
     "min_trust_level": "observer", "target_zones": ["default"] }
   ```
   `forward.json`: `{ "only_local": true, "min_score": 0.0, "scenarios": ["ssh-bruteforce"], "max_ttl_secs": 86400 }`.
   Manual blocks have no scenario; they are checked under the pseudo-scenario `"manual"`.
   They are accepted only if `"manual"` is listed in `accept.json`, and forwarded only if `forward.json` allows
   `"manual"` (empty list: no restriction).
   Optional: `--rate-limits <JSON>` (keys: `messages_per_minute`, `message_burst`, `verify_per_minute`,
   `verify_burst`, `max_message_bytes`, `max_new_decisions_per_hour`, `max_covered_addresses`), `--disabled`
   (import, but do not activate), `--trust-score <f64>`.
   Also possible via the panel (page „Peers“ (peers), with fingerprint display and a mandatory checkbox) or REST
   (`POST /api/v1/peers`).
4. Check and manage:
   ```sh
   swarmblockctl peer list
   swarmblockctl peer show <peer-id>
   swarmblockctl peer update <peer-id> --receive-mode apply   # only after observation
   swarmblockctl peer disable <peer-id>   # disconnects streams
   swarmblockctl peer enable <peer-id>
   swarmblockctl peer withdraw <peer-id>  # emergency stop: withdraws adopted decisions
   swarmblockctl peer remove <peer-id>    # key goes onto the revocation list
   swarmblockctl peer remove <peer-id> --keep-key   # temporary only: key stays valid
   ```

Notes:

- **Who connects:** the side with the lexicographically smaller `master_id`; the other side only accepts.
  Both sides must have imported the peer.
- **Receive modes:** `apply` (adopts after quorum), `observe` (display only), `none` (discard). As a starting
  point, use `observe`. The quorum at peer level (`k_peer`, `t_peer`, …) is in the zone policy (section `peer`).
- **`operator_id`:** contributions from the same operator count as **one** vote. `receive_mode = apply` without
  an `operator_id` is only for peers that have been manually checked as trustworthy; the API warns and writes an
  audit note `peer.warning`.
- **Trust:** levels `untrusted`, `observer`, `trusted`, `core`; the `min_trust_level` of the accept policy then
  filters on them. Roles: `peer`, `upstream_community`, `downstream_submaster` (the community logic is active only
  with `[community] enabled`, see STATUS.md).
- **Community membership (`upstream_community`):** a sub-master pins the community master with this role.
  The community master sends block decisions only after its own independence quorum `k_c` has confirmed them
  (and after the canary stage). In the zone policy, `peer.k_peer` (default 2) is normally still required, so a
  single community upstream leaves such a decision pending; `k_peer = 1` would make it work, but it then applies
  to all ordinary peers as well. To let the community quorum count alone in one zone, set
  `"community_counts_as_quorum": true` in the zone's `peer` section (default `false`). Switch it on only if this
  zone should trust the community operators' quorum. A community decision counts alone only if all of these hold:
  - the sender has role `upstream_community`;
  - the origin equals the sender (not relayed, no provenance hops);
  - the decision is not `single_source`;
  - source community and action block;
  - the sender's weight (`base_weight`: its trust score, lowered by penalties, at most that of the origin) is at
    least the zone's `peer.t_peer` (default `1.0`).

  Below the threshold the normal quorum path applies, so a penalized community peer never counts alone. The accept
  policy, `min_score`, allowlists and never-block still apply. Canary decisions (`observe`) and decisions from other
  peers never count alone. The adoption reason appears in the audit entry `peer.decision_applied` (field `adoption`:
  `peer_quorum` or `community_counts_as_quorum`).
- **Manual blocks:** narrow manual blocks (up to /24 or /64) go to peers with `send_enabled` and are counted there
  as `single_source`, so they are never sufficient on their own for adoption. Wide admin blocks (`admin_wide`),
  by contrast, never leave the master. If a shared block is removed, the withdrawal is sent to the peers.
  This also applies to allowlist changes: the original decision is withdrawn, and the cut-out parts are sent as
  new decisions.
- **Remove for now:** with `--keep-key` (API: `DELETE /api/v1/peers/{id}?keep_key=true`), the peer is removed
  without revoking its key; re-importing the same key afterwards is possible. Without the option, the key stays
  revoked.
- **Review confirmed decisions:** the community admin sees such review cases in `GET /api/v1/community` in the
  field `review_needed: true` (in the panel as „Prüfung nötig“ (review needed)). They remain active until the
  admin withdraws them. This is done via `POST /api/v1/community/decisions/{id}/withdraw` with an optional field
  `reason`, or in the panel via „Zurückziehen“ (withdraw) (reason and confirmation). The withdrawal is allowed
  only for the master admin, applies to confirmed and unconfirmed decisions, and removes them from distribution;
  contributors do not lose any trust in the process. The ID is the `observe_id` from `GET /api/v1/community`.
  Responses: 204 on success, 404 for an unknown or expired decision (also when the community role is not active),
  409 if it has already been withdrawn, 403 for non-admins.
- **Not finished:** revocation of certificates and keys to peers (see STATUS.md).

---

## 10a. Setting up a community master

A community master issues a signed key directory of its sub-masters (`downstream_submaster`) and confirms a
block decision only when at least `k_c` independent operators contribute to it. Sub-masters receive the
confirmed decisions as an upstream peer (`upstream_community`). Each sub-master decides itself, through its zone
policy, whether such a decision counts alone. The consensus logic is in `crates/swarmblock-master/src/peer/consensus.rs`.

**No community decision appears before at least `k_c` independent operators** (distinct `operator_id` values)
are involved. A single operator can never form a quorum.

1. **Prerequisites**
   - A separate master instance for the community master, with its own `init` (its own CA and keys; do not copy
     the key store of a sub-master).
   - `peer_listen` and `[peer] public_endpoint` reachable from all sub-masters (see section 10).
   - One agreed `operator_id` per participating operator. There is no ASN weighting (no ASN database yet);
     `operator_id` is the only independence criterion.

2. **Enable `[community]` on the community master.** The table is described in `crates/swarmblock-master/examples/master.toml`
   and defined in `crates/swarmblock-master/src/config.rs` (`CommunityConfig`). Only `enabled = true` is required; the
   other keys are shown with their defaults:

   ```toml
   [community]
   enabled = true
   directory_validity = "7d"            # issued key directory; reissued after half of it (default "7d")
   k_c = 3                              # independent operator_id values (default 3, minimum 2)
   t_c = 1.0                            # threshold for the sum of the weighted votes (default 1.0)
   max_weight_per_vote = 0.6            # cap per vote, must be < t_c (default 0.6)
   window = "1h"                        # time window of candidate collection (default "1h")
   canary_period = "1h"                 # observation before promotion, at least "10m" (default "1h")
   canary_required = true               # promote only after delivery to a canary peer (default true)
   k_dispute = 3                        # 2 <= k_dispute <= k_c (default 3)
   t_dispute = 0.8                      # must be > max_weight_per_vote (default 0.8)
   max_new_per_hour = 200               # new community decisions per hour (default 200)
   max_new_per_operator_per_hour = 50   # per operator_id and hour (default 50)
   max_covered_addresses = 20000        # covered address units of active decisions (default 20000)
   allowlist_file = "/etc/swarmblock/community-allowlist.txt"  # search engines, CDNs, root servers, resolvers
   ```

   Further keys with defaults: `single_source_weight` (0.1; the maximum weight of a `single_source` contribution),
   `max_candidates` and `max_decisions` (10000 each), `max_ttl` ("24h"), `dispute_pause` ("30m"), `dispute_pause_max` ("24h"), `dispute_min_trust` (0.2), `dispute_max_per_hour` (10),
   `auto_dispute` (true; applies on sub-masters too), `withdraw_cooldown` ("24h"),
   `penalize_contributors_on_withdraw` (true), `allowlist` (list of CIDR networks).

   The master rejects the configuration if `k_c < 2`, `k_dispute < 2` or `k_dispute > k_c`, `max_weight_per_vote >= t_c`,
   `t_dispute <= max_weight_per_vote`, `canary_period < 10m`, or `dispute_pause_max < dispute_pause`.
   The community allowlist consists of the reserved and private networks (built in) plus `allowlist` and
   `allowlist_file`. Search engines, CDNs, root servers and large resolvers are not built in: maintain them there.
   Without either, the master warns at startup. The file is re-read every 5 minutes.

3. **Exchange peer offers and pin the community master.** Compare the fingerprints out of band, as in section 10.
   - On the community master, export its offer:
     ```sh
     swarmblock-master peer export --config /etc/swarmblock/master.toml > offer-community.txt
     ```
   - On each sub-master, import it with role `upstream_community`. The sub-master must send to it (its decisions
     go up to the community master) and starts with receive mode `observe`:
     ```sh
     swarmblockctl peer add offer-community.txt \
       --role upstream_community --send-enabled true --receive-mode observe
     ```
   - On the community master, import each sub-master with role `downstream_submaster`, its own `--operator-id`,
     and sending enabled. Start with receive mode `observe`. Only sub-masters with receive mode `apply` count toward
     the quorum:
     ```sh
     swarmblockctl peer add offer-submaster-a.txt \
       --role downstream_submaster --operator-id betreiber-a \
       --send-enabled true --receive-mode observe
     ```
   - Set `--canary true` on at least one sub-master (only role `downstream_submaster` accepts it). Canary peers
     receive new decisions first as `observe`; promotion waits for them if `canary_required` is set.
   - After observation, switch to `apply`:
     ```sh
     swarmblockctl peer update <peer-id> --receive-mode apply
     ```
   - The community master issues a signed key directory of its sub-masters (each with its `operator_id`) and
     sends it over the peer link. Sub-masters need no manual step for it.

4. **Trust and accept policy.** An import starts with trust level `untrusted` and trust score `0.0`, and a vote
   weighs its trust score. Trust is raised by hand:
   ```sh
   swarmblockctl peer update <peer-id> --trust-level trusted --trust-score 0.8
   ```
   - On the community master, each vote weighs at most `max_weight_per_vote` (0.6). The weighted votes must add up
     to at least `t_c` (1.0) and come from at least `k_c` operators. Sub-masters with trust 0 contribute nothing.
   - On a sub-master, a community decision counts alone only if the community master's trust is at least
     `peer.t_peer` (default `1.0`) and `community_counts_as_quorum` is set for the zone (see the bullet
     "Community membership" in section 10). Raise the trust of the community peer only if you want that.
   - The accept policy of a sub-master (`--accept-policy`, section 10) decides what is taken over. Without an
     entry nothing is accepted, and an empty `scenarios` list accepts nothing. Trust changes later come from trust
     feedback in `[peer]` (`trust_penalty`, `trust_gain`, `trust_floor`, `trust_cap`; default cap 0.8).

5. **Optional, on sub-masters:** set `"community_counts_as_quorum": true` in the zone's `peer` section, only if the
   zone should trust the quorum of the community operators (see section 10).

6. **Check that it works**
   - `swarmblockctl community status` shows open candidates, canary and distributed decisions and disputes. The same
     view is at `GET /api/v1/community` and on the panel page **Community** (role `viewer` or higher).
   - `swarmblockctl peer list` and `swarmblockctl peer show <peer-id>` show connection state, role, receive mode and trust.
   - Audit entries on the community master: `community.key_directory_issued`, `community.decision_created`,
     `community.decision_promoted`, `community.decision_confirmed`, `community.decision_withdrawn`, `community.dispute`.
     On a sub-master: `peer.key_directory_accepted`, `peer.decision_observed`, `peer.decision_applied` (field `adoption`:
     `peer_quorum` or `community_counts_as_quorum`), `peer.decision_dropped`.
   - Metrics: there is no community-specific metric. Use `swarmblock_peer_connected`, `swarmblock_peer_decisions_received_total`,
     `swarmblock_peer_decisions_sent_total`, `swarmblock_peer_decisions_applied_total` and `swarmblock_peer_messages_dropped_total`.

7. **Common problems**

   | Symptom | Cause and check |
   |---|---|
   | No community decision at all | Fewer than `k_c` distinct `operator_id` values with weight. Check the `operator_id` of each downstream peer and that its receive mode is `apply`. |
   | Decision stays pending on a sub-master | The zone still requires `peer.k_peer`. A community decision alone needs `community_counts_as_quorum` and community trust at least `t_peer`. `observe` decisions never count alone. |
   | Promotion does not happen | Alarm `community_no_canary_peers`: no connected sub-master with `canary = true`, or no verified delivery to one. |
   | Candidates rejected | `community_limit` (hourly or coverage limits), `community_allowlisted` (target is in the community allowlist), `cooldown` (target was withdrawn by a dispute quorum; wait for `withdraw_cooldown`), `scenario_disagreement` (no scenario common to all contributions). |
   | Confirmed decision under review | Audit `community.dispute_review` and alarm: an administrator decides with `POST /api/v1/community/decisions/{id}/withdraw` (see the review paragraph in section 10). |
   | Decisions withdrawn | Reason `submaster_removed`: a sub-master was disabled, removed or no longer in receive mode `apply`. |
   | Warning on import or update | `peer.warning`: receive mode `apply` without `operator_id`. |
   | Peer does not connect | The side with the lexicographically smaller `master_id` dials. Both sides must have imported each other. A changed offer or fingerprint mismatch means: compare the fingerprints again. |

Small masters that join a community through an access master (`swarmblockctl community join`) are a separate role and
not covered by this procedure. For the access portal, see section 11a.

---

## 11. Operation

### 11.1 Metrics and health

The master serves `GET /metrics` (Prometheus; with `metrics_token_file` as bearer token) and `GET /healthz`
(only `ok`, without token) on `metrics_listen` (default `127.0.0.1:9464`). Examples of metrics:
`swarmblock_signals_accepted_total`, `swarmblock_decisions_created_total`, `swarmblock_snapshots_sent_total`,
`swarmblock_deltas_sent_total`, `swarmblock_enrollments_total`, `swarmblock_streams_active`,
`swarmblock_dry_run_active{scope="master"}`, `swarmblock_peer_connected`, `swarmblock_peer_decisions_applied_total`,
`swarmblock_job_runs_total`. Metrics never carry IP addresses as labels. The bouncer has its own metrics listener
(`[metrics] listen`). The admin API offers `GET /api/v1/health`, `zone stats` (`swarmblockctl stats --zone Z [--since 1h]`),
and the audit log (`swarmblockctl audit --limit 50`).

### 11.2 Backups

To back up: `data_dir` (SQLite `master.db`, WAL mode, and the keystore under `<data_dir>/keys` or `[keystore] dir`),
`master.toml`, and, **separately**, the keystore passphrase. For a consistent backup, stop the master briefly or use
SQLite's online backup function (`sqlite3 master.db ".backup …"`, included in the dev image). Without the keystore
and passphrase, a master cannot be restored; a new master would have a new CA and new keys, and all clients would
have to re-enroll. Clients: `state_dir` (keys, `state.db`) and `/etc/swarmblock/master.pub`.

### 11.3 Upgrades and migrations

The master and client run their SQLite migrations (`crates/swarmblock-master/migrations/sqlite`,
`crates/swarmblock-client/migrations`) automatically when the database is opened (`sqlx::migrate!`).
Recommended order: back up, update and start the master, then the clients and bouncers. There is no documented
downward migration; back up before every upgrade.

### 11.4 Keys and certificates (known limitations)

- **Master server certificate:** validity **365 days** (`SERVER_CERT_VALIDITY` in `crates/swarmblock-master/src/init.rs`),
  issued by the master CA. The master checks it at startup and then every `service.server_cert_check_interval`
  (default 6h). If the remaining lifetime is below `service.server_cert_renew_before` (default 30d), it issues a new
  certificate with the same CA and a **new TLS key**, stores the key (keystore) and the certificate (database), and
  writes the audit event `master.server_cert_renewed`. **Hot reload:** client, enrollment, peer and admin listeners,
  as well as new outgoing peer connections, use the new certificate from the next handshake on, without a restart;
  existing connections keep the old one (a handshake running exactly during the exchange may fail and is retried by
  the peer). Clients and peers pin the CA and the hybrid key, not the leaf certificate. Metrics:
  `swarmblock_server_cert_expires_in_seconds`, `swarmblock_server_cert_renewals_total`.
- **Master CA:** validity **10 years** (3650 days, `CertificateAuthority::generate`). There is **no CA rotation**
  (not part of this scope): if the CA expires, all participants must re-enroll (new CA, new token with a new CA
  fingerprint); peer import (`validate_ca_certificate`) rejects expired CAs. The TLS library itself does not evaluate
  the validity of the trust anchor – do not rely on it. The master logs a warning from 90 days of remaining lifetime
  (at startup and every 6h) and exports `swarmblock_ca_expires_in_seconds`; set up an alert on this metric.
- **Client and bouncer certificates:** validity `cert_validity_client` (default 7 days, 1h to 90d).
  **Automatic renewal:** the client and bouncer renew as soon as the remaining lifetime falls below
  `master.renew_remaining_fraction` of the total lifetime (default 1/3, with jitter, up to 20 % earlier). They
  generate a new Ed25519 TLS key and CSR locally and call `ClientService.Renew` on the normal mTLS listener (identity
  only from the still-valid certificate and the store; the CSR is evaluated only for the public key; proof = hybrid
  signature `CTX_RENEW` over `BLAKE3(csr) || TLS exporter`). Only active, non-revoked participants; minimum interval
  `service.cert_renew_min_interval` (default 10 min) per client. The new certificate is stored atomically (0600); the
  daemon accepts the CA only if its fingerprint matches the pinned one; afterwards the daemon reconnects. The old
  certificate remains valid until it expires, recorded as the previous serial number; removing
  the client revokes both. Failures are retried with backoff (warning; client: `DaemonStatus::cert_renewal_failures`,
  bouncer: metric `cert_renewal_failures_total`). If the certificate has expired at startup or reconnect, the daemon
  aborts with "re-enrollment is required" (remove the state directory, re-enroll). Audit: `client.cert_renewed`; metric
  `swarmblock_cert_renewals_total{kind,result}`.
- **Master key rollover** (key rollover announced by the old key) is not implemented; a new master key requires new
  enrollment of all participants.
- **Changing the keystore passphrase:** no command exists.
- **Revocation:** removing a client or peer puts its key on the master's revocation list (enrollment prevents reuse).

### 11.5 Security operation

Keep API tokens time-limited (at most 365d) and manage them with `swarmblockctl api-token list|revoke <token-id>`.
Make the admin API reachable only from the management network. `swarmblock-master user reset-totp` ends all
sessions of a user.

---

## 11a. OIDC login at the access portal

By default, the access portal (`[access.portal]`, see `examples/master.toml`) signs users in via a one-time
email link. In addition, you can connect providers with OpenID Connect (OIDC), for example Google, Microsoft
Entra, GitLab or Keycloak. Without `[[access.portal.oidc]]` entries, everything stays with the email link.

**Only providers with OIDC discovery are supported** (they publish their endpoints and keys under
`<issuer>/.well-known/openid-configuration`). **GitHub is not supported:** for user sign-in, GitHub offers no
OIDC, only OAuth2, and it provides a verified email address only through an additional API call.

**Canonicalization of email addresses:** accounts and bans are tied to a hash of the canonicalized address. The
settings `dot_insensitive_domains` and `plus_insensitive` (section `[access.portal]`) decide how addresses are
canonicalized. They must be fixed before the first registration. On the portal's first start, the master stores
the version, the fingerprint and these effective settings. If a later start finds a different implementation or
different settings, the portal does not start (audit `access.portal_refused`); the rest of the master keeps
running. If the settings were changed, set them back to the stored values named in the log. If the implementation
changed, a migration is needed that moves accounts and bans to the new rules.

**Network targets:** the master checks every address it connects to (discovery, keys, token):

- Public addresses are allowed.
- Private and other non-public addresses (for example 10.x, 172.16.x to 172.31.x, 192.168.x, IPv6 fc00::/7) are allowed only for the host of `issuer_url`. So a provider in the internal network works if its endpoints are on that host. Endpoints on other hosts with private addresses are refused.
- Loopback (127.0.0.0/8, ::1) and link-local addresses (169.254.0.0/16, fe80::/10, for example cloud metadata such as 169.254.169.254) are always refused.

### 11a.1 Configuration

```toml
[access.portal]
enabled = true
public_url = "https://portal.example.org"   # https, no path; base of the redirect URI
# ... other [access.portal] settings as above ...

[[access.portal.oidc]]
name = "google"                              # slug [a-z0-9-], unique; button on the sign-in page
issuer_url = "https://accounts.google.com"   # https only
client_id = "1234-abc.apps.googleusercontent.com"
client_secret_file = "/etc/swarmblock/oidc-google-secret"
scopes = ["openid", "email"]                 # default; "openid" is required
allowed_email_domains = ["gmail.com"]        # required: allowed email domains of this provider

[[access.portal.oidc]]
name = "keycloak"
issuer_url = "https://sso.example.org/realms/main"
client_id = "swarmblock"
client_secret_file = "/etc/swarmblock/oidc-keycloak-secret"
allowed_email_domains = ["example.org"]
```

- `name` appears as the label of the sign-in button and in the path (`/oidc/<name>/start`). Names must be unique.
- `allowed_email_domains` is a **required field** (no default; if it is missing or the list is empty, the service
  does not start). It lists the email domains whose addresses this provider issues. Each entry is exactly one
  domain, without subdomains: `example.org` does not allow `mail.example.org`. Domains are normalized like the
  addresses (IDNA, lowercase); the configuration rejects duplicate entries and invalid domains. Addresses from
  other domains are rejected (audit reason `domain_not_allowed`).
- `allowed_email_domains = ["*"]` allows **all** domains. The entry `"*"` must then stand alone. Use it only with
  providers that really verify addresses, such as Google for `gmail.com`. With a self-hosted Keycloak or GitLab
  with open registration, or with a resold domain, an attacker can create the address `victim@example.org` there,
  which the provider reports as verified. With it, they sign in to the victim's account, or they bind themselves
  to the address before the victim registers. Therefore set the list for each provider individually.
- `use_proxy` (default `false`) determines whether the OIDC client uses the environment variables `HTTP(S)_PROXY`.
  By default it connects directly, and the protection against internal targets (SSRF) checks every target address.
  With `use_proxy = true`, the proxy resolves the addresses, and the protection lies with the proxy. The master then
  logs a warning at startup. The switch applies per provider, because each provider has its own HTTP client.
- The client secret is **never** in the configuration, but in the file `client_secret_file`: one line, a regular
  file (no symlinks, no special files), at most 4 KiB. The file must have mode `0600` (only the owner has access);
  the service rejects other permissions at startup. The secret does not end up in logs or in the audit.
- The service reads the discovery data at startup and then re-reads it hourly. If a refresh fails, the last valid
  state stays in use. As long as a provider has never been loaded successfully, its button is not usable (message
  „nicht verfügbar“ (not available)); the portal itself keeps running.

### 11a.2 Register the redirect URI with the provider

The redirect URI is fixed and is derived from `public_url` and the provider's name:

```
<public_url>/oidc/<name>/callback
# example: https://portal.example.org/oidc/google/callback
```

Enter exactly this URI as the „Authorized redirect URI“ (or „Valid redirect URI“) with the provider, with the same
scheme, host and path. The login uses the authorization code flow with PKCE; for this, a client secret must be
created at the provider as a „Web-Anwendung“ (web application).

### 11a.3 What is accepted

- **Only verified email addresses.** The provider must deliver `email` and `email_verified = true` in the ID token.
  Without a confirmed address, there is no sign-in (audit reason `email_unverified`). Check this for each provider
  before setting it up.
- **Microsoft Entra ID (own company tenant).** Entra usually does not deliver `email_verified`. For sign-ins via
  Entra to work, set `trust_unverified_email = true` for this provider, and enter only the tenant's own domains in
  `allowed_email_domains`, for example `["example.org"]`. The portal then accepts addresses without
  `email_verified`, but only on these domains; other domains are rejected as usual (`domain_not_allowed`).
  ```toml
  [[access.portal.oidc]]
  name = "entra"
  issuer_url = "https://login.microsoftonline.com/<tenant-id>/v2.0"
  client_id = "<application-id>"
  client_secret_file = "/etc/swarmblock/oidc-entra-secret"
  allowed_email_domains = ["example.org"]
  trust_unverified_email = true
  ```
  **Warning:** with this switch, you trust the provider to verify the addresses of these domains. An account on
  these domains can then also be created without a confirmed address. Use the switch only for tenants that belong
  to your organization, and never together with `"*"` (the configuration rejects that). The sign-in is recorded in
  the audit entry `access.portal_login` with `email_trust = "provider_policy"`.
- **Disposable addresses** (list `disposable_domains_file`) are also rejected at OIDC sign-in.
- **Banned identities** are rejected, regardless of the route: both the email address and the provider account
  (issuer and subject) can be banned.
- **The waiting period after self-deletion** also applies to OIDC sign-ins.
- **The first OIDC binding is reported by email.** If a provider account is bound to an existing account for the
  first time (see 11a.4), the portal sends a notification to the account's contact address. It names the provider
  and asks the recipient to inform the operator if they do not recognize it. The email contains neither the subject
  nor a token. If the account has no contact address, the notification is silently omitted. A failure to send does
  not abort the login.
- **Only asymmetrically signed tokens** (RS256, PS256, ES256, EdDSA, among others). `alg: none` and HMAC tokens are
  rejected.

### 11a.4 One account, two ways to sign in

An account belongs to one email address, regardless of how one signs in:

- Whoever registered via an email link and afterwards signs in via OIDC with the **same verified address** ends up
  in the **same account**. At the first OIDC sign-in, the provider account is bound to this account.
- A new user signing in with OIDC thereby creates an account if the address is still unknown.
- A provider account (issuer and subject) belongs to exactly **one** address. If the same provider account signs in
  with a **different** address, this is rejected („an eine andere Adresse gebunden; wenden Sie sich an den
  Betreiber“ (bound to another address; contact the operator)). No second account is created. The same applies if an
  account is already bound to another provider account.
- The binding is never stored in plain text, but as a keyed hash (BLAKE3 with its own key context). An audit entry
  with provider and reason, but without the address, records every rejected sign-in.

### 11a.5 Verify operation

- The sign-in page shows one link per configured provider; without entries there are none.
- `curl` test of the discovery document: `curl -fsS https://accounts.google.com/.well-known/openid-configuration`.
- If the login fails, the page deliberately shows only „fehlgeschlagen“ (failed). The reason is given in the audit
  entry `access.oidc_rejected` (field `reason`, e.g. `email_unverified`, `disposable`, `subject_bound_elsewhere`,
  `domain_not_allowed`, `state_unknown`, `token_exchange`).

### 11a.6 Lift a ban

An admin lifts a ban with `swarmblockctl access unban --identity-file <file|->`; the address comes from a file or
from stdin, never as an argument. The command removes the ban entry together with all OIDC accounts attached to it,
and writes the lifting to the audit log without the address (`access.ban_removed`). Afterwards the address can
register again, provided no waiting period after a self-deletion is still running.

## 12. Troubleshooting

| Symptom | Cause / solution |
|---|---|
| Master does not start: passphrase | `passphrase_file` is missing, wrong permissions (must be 0600, owned by root/the master user, no symlink), fewer than 16 characters, or, with systemd, the path differs from `/run/credentials/swarmblock-master.service/keystore_passphrase` |
| Master: `NotInitialized` | `init` is missing; `data_dir`/`master_id` do not match the initialized database (error "master_id in configuration differs …") |
| `init` aborts, marker `.init-incomplete` | `init --force-cleanup` |
| Startup error of admin/metrics listener | Non-loopback address is not in `admin_allowed_networks` (metrics additionally need `metrics_token_file`) |
| ctl: certificate error | wrong/old CA (run `ca-export` again), URL host not in `server_names`, system time |
| ctl: "token file … must not be accessible by group or others" | `chmod 600` of the token file |
| Panel: login/write returns 403 | `admin_allowed_origins` does not match the origin exactly; behind a proxy, check `admin_trusted_proxies`/`admin_allowed_sources` |
| Panel: cookie is not set | No HTTPS, or CA not trusted (the `__Host-` cookie requires Secure) |
| Enrollment fails | token expired or already used (create a new one); endpoint `enroll_public_endpoint` not reachable from outside; rate limit (`enroll_per_minute`); fingerprint mismatch (wrong master/MITM). Only generic errors are shown to the outside; details are in the master log |
| Client: "missing pinned … run `swarmblock-client enroll` first" | `enroll` was not run (successfully), or a different `state_dir` is used |
| Client stays `pending` | `swarmblockctl client approve --zone … <id>` |
| Daemon: "cannot read scenario package" | `scenario_package` is missing or invalid (see 8.5) |
| Enforcer rejects configuration/key | Owner/permissions: `enforcer.toml` and `master.pub` owned by root, not writable by group or others, no symlinks, not owned by `ipc.peer_uid`; `enroll` as root |
| Enforcer: `master_endpoints must list at least one master address` | Enter the master's IP address(es); the enforcer accepts only IP addresses. The client daemon protects the master hostname from `client.toml` automatically |
| nft set stays empty | Dry run active (local, client, zone or master) or no control frame yet (fail-safe); check enforcer log/status |
| Daemon cannot reach the enforcer socket | Socket 0660 in group `swarmblock`, wrong `ipc.peer_uid`, enforcer not running |
| Bouncer does not start: version file missing/corrupt | `run --reset-rollback-state` (deliberately) |
| AWS target aborts: foreign entries | `take_ownership = true` after checking them |
| Peer does not connect | both sides imported? `peer_listen`/port reachable; `public_endpoint`/`tls_server_name` match; peer `enabled`; time in sync (envelopes have validity windows); only the side with the smaller `master_id` initiates |
| Peer decisions are not adopted | `receive_mode`, `accept_policy` (scenarios, `target_zones`), `min_trust_level`, quorum `k_peer`/`t_peer`, source limits; metrics `swarmblock_peer_decisions_received_total{result}` |
| Logs | Master/client/bouncer log to stderr (journald); master optionally `--log-json`; level via `RUST_LOG` (master: `EnvFilter`, default `info`) |
