English | [Deutsch](README.de.md)

# swarmblock-bouncer-agent

Small, read-only helper service for target hosts without a remote API:
**BSD pf (FreeBSD/OpenBSD)** and the **Windows firewall**. The agent pulls the signed blocklist of a zone
from the agent listener of the remote bouncer (`swarmblock-bouncer`, TECH_STACK 2.10), checks it itself, and
reconciles a local backend with it. It accepts no data and never talks to the master.

## Two processes (privilege separation, TECH_STACK 2.10 / 2.2)

```
 Remote bouncer  --mTLS + hybrid channel binding-->  run (unprivileged)
                                                      |  Unix socket, peer UID check,
                                                      |  typed values only
                                                      v
                                              apply-daemon (privileged) --> pf table
```

* **`run`** (own user, no rights on the target): network, TLS, transport, certificate renewal, metrics. It checks
  **nothing** itself and passes on the ORIGINAL signed snapshot/delta bytes. A bug in the network or parser code
  therefore does not lead to rights on the target host.
* **`apply-daemon`** (small, privileged): accepts only typed values via the local IPC: `Forward` (kind snapshot/delta plus
  the unchanged `Signed` message), `Endpoints` (host addresses of 4/16 bytes, at most 16, protective only) and `Status`.
  Everything else (unknown kind, wrong address size, frames that are too large, non-protobuf) is answered as invalid and
  never touches the target. It checks itself: hybrid master signature (Ed25519 + ML-DSA-65, both valid) against the
  pinned master key, zone, monotonic version (rollback protection across restarts), `valid_until`, prefix limits including
  the admin exception (only with a signed `admin_wide`), never-block/allowlist with cutting out gaps, cap
  (`limits.max_entries`, eviction by lowest score, alarm in the log), and dry run. Only formatted `IpNet` values reach `pfctl`.
* **Trust assumption `Endpoints`**: the addresses of the remote bouncer are reported by the unprivileged process without
  verification. A compromised `run` process can therefore only create additional exceptions (at most 16 host addresses that
  are never blocked), never add entries or shrink the never-block set. Every change to the reported set is logged together
  with the addresses (level info).
* **Never-block on source errors**: interface addresses, gateways and resolvers are derived per source; on an error
  (netstat timeout, missing route during a network flap, unreadable `resolv.conf`) the last successful state is kept. The
  set shrinks only through a successful, non-empty derivation, or after 3 consecutive successful empty results. Errors are
  logged as throttled warnings and counted in the metric `swarmblock_agent_protect_derive_failures_total`.
* **IPC**: Unix socket (directory 0750, socket 0660); every connection is checked via `SO_PEERCRED`/`LOCAL_PEERCRED`
  against `ipc.peer_uid` (optionally `peer_gid`); foreign peers are disconnected without a response. Frames: `u32` length
  plus protobuf, limit `ipc.max_frame_bytes` (checked before allocation), timeouts, at most 4 concurrent connections
  (the same for the Unix socket and the Windows named pipe). The socket directory must belong to the effective user, must
  not be a symlink, and must not be writable by group/others or accessible to others. The socket is created in a private
  subdirectory (0700), gets mode 0660 there, and is atomically renamed to `socket_path` (no `umask`, no `chmod` on the
  final path).
* **Separate state**: `state_dir` (identity) belongs to the unprivileged user; `apply_state_dir` (rollback counter,
  applied entries) belongs to the privileged process and is not writable by the unprivileged user, otherwise a compromised
  `run` process could reset the rollback protection. `--reset-rollback-state` belongs only to `apply-daemon`. At start,
  `apply_state_dir` must belong to the effective user, have mode 0700, and must not be a symlink (otherwise a startup error,
  no silent `chmod`); it must not be the same as `state_dir` and must not lie inside or above it. `entries.json`,
  `version` and `rollback-armed` are read without following symlinks (`O_NOFOLLOW`) and with an owner check; at start the
  persisted entries are checked again against prefix limits, never-block, `max_wide_blocks` and the cap. The
  `apply-daemon` loads its configuration like a trusted file (no symlink, owner root/own user, not writable by group/others);
  `backend.pfctl` must be root-owned and not writable by group/world, and its parent directories must not be
  world-writable (the sticky bit counts as safe).

## Authentication at the pull endpoint (mTLS + hybrid channel binding)

Bouncer agents **no longer use a bearer token**. For this, the remote bouncer runs its own listener (`[agent_pull]`)
with its own small CA. Each connection requires: TLS 1.3, exclusively `X25519MLKEM768`, a client certificate from this
CA **and** hybrid channel binding (its own context/exporter label `swarmblock-pull-channel-binding-v1`, separate from the
master channels) against the hybrid key of the agent registered at enrollment, or the pinned key of the endpoint. The
binding happens before the HTTP start. For every request, the remote bouncer checks again that the agent is registered
and not revoked.

1. Remote bouncer: `swarmblock-bouncer agent token create --config <p> --name web-1 [--ttl 1h]` issues a one-time token
   (zone, CA fingerprint and hybrid key ID of the endpoint, endpoint, 256-bit secret; default 1 h, at most 7 days).
2. Agent host (as the user of `run`):
   `swarmblock-bouncer-agent enroll --config <p> --token-file <file|->`
   (never pass the token as an argument). The agent generates a hybrid key, a TLS key and a CSR locally, connects without
   a certificate (CA pinned by fingerprint, endpoint pinned by key ID), proves possession of the key (context
   `swarmblock-agent-enroll-v1`: token, CSR, key, TLS exporter), and receives its certificate. Result:
   `state_dir/identity.bin` (0600, atomic).
3. From then on, only pull via mTLS + channel binding. The certificates are short-lived
   (`agent_pull.cert_validity_secs`, default 7 days) and are renewed when less than
   `pull.renew_remaining_fraction` (default one third) of their lifetime remains (`POST /v1/agent/renew`, proof
   `swarmblock-agent-renew-v1` over the CSR hash and exporter, new TLS key, same hybrid key). If the certificate has
   expired, renewal is no longer possible (enroll again).
4. Revocation: `swarmblock-bouncer agent revoke --config <p> <id|name>`; list:
   `swarmblock-bouncer agent list --config <p>`. Revocation takes effect immediately (also on open connections),
   without restarting the daemon.

## Flow

1. **Fetch** (`run`): `GET /v1/snapshot` at start, on a gap in the delta chain, and every `snapshot_refresh_secs`;
   otherwise `GET /v1/deltas?from=<version of the apply-daemon>`. Responses are read as a stream with a hard limit
   (`max_response_bytes`); timeouts; on errors, exponential backoff with jitter. No proxies, no redirects, only the
   pinned CA.
2. **Check and apply** (`apply-daemon`) as above. Invalid data is discarded; the last valid state stays active until its
   `valid_until`; after that the target set is empty and all own entries are removed.
3. **Never-block automatically** (in addition to `never_block`/`allowlist` and the built-in reserved ranges): own interface
   IPs, default gateway, DNS resolvers, and the endpoint of the remote bouncer (IP literal from the configuration; resolved
   addresses are reported by `run` as host addresses, and they can only protect). The derivation is renewed on every
   cycle: Linux `/proc/net/route` + `/proc/net/ipv6_route`, FreeBSD/OpenBSD `netstat -rn`, resolvers from
   `/etc/resolv.conf`; Windows: `route print` (not executed); resolvers there must be entered in `never_block`.
4. **Expiry and cleanup**: The `apply-daemon` persists the enforced set with `expires_at` per entry and `valid_until` of
   the list (`apply_state_dir/entries.json`, 0600). It removes expired entries itself at the interval `interval_secs`,
   even if the remote bouncer is unreachable. At start it reconciles the target with this set: expired and orphaned entries
   disappear; without persisted state (or after `valid_until`), the own table is emptied until a valid list arrives. If the
   process fails without restarting, entries remain until the next run (TECH_STACK 2.10, known limitation).
5. **Dry run** (`dry_run = true`, local only): no new entries, removals continue, "would block" in the log. If the remote
   bouncer itself runs in dry run, it delivers no new block entries.
6. **Metric and alarm "bouncer not in sync"** (TECH_STACK 2.7): optionally `[metrics] textfile` (Prometheus text format
   for the textfile collector of node_exporter, rewritten atomically on each cycle): `swarmblock_agent_in_sync`
   (0 = alarm), `..._last_successful_pull_timestamp_seconds`, `..._last_successful_sync_timestamp_seconds`,
   `..._sync_failing`, `..._list_state`, `..._list_version`, `..._entries`, `..._evicted_entries`, `..._dry_run`.
   Not in sync: no successful pull since max(3 x `interval_secs`, 120 s), the last target reconciliation failed, no
   valid list, or `apply-daemon` unreachable; additionally a log line `ALARM: bouncer agent not in sync`. The remote
   bouncer exports `swarmblock_bouncer_agent_last_pull_timestamp_seconds{agent,name}` per agent
   (alarm: `time() - metric > X`).

## Installation and configuration

Build the binary: `cargo build --release -p swarmblock-bouncer-agent`. Invocation:

```
swarmblock-bouncer-agent enroll       --config /usr/local/etc/swarmblock/bouncer-agent.toml --token-file -
swarmblock-bouncer-agent apply-daemon --config /usr/local/etc/swarmblock/bouncer-agent.toml
swarmblock-bouncer-agent run          --config /usr/local/etc/swarmblock/bouncer-agent.toml
```

Example: [`examples/bouncer-agent.toml`](examples/bouncer-agent.toml).
Unknown fields are rejected (the former `pull.token_file`, `pull.ca_file` and `pull.server_cert_sha256` are removed). Files:

| File | Requirement (Unix) |
|---|---|
| `state_dir/identity.bin` | identity after `enroll` (key!), not a symlink, owner root/own user, mode 0600 |
| `master_public_key_file` | `HybridPublicKey::to_bytes` (like `master.pub` on the client), not a symlink, not writable by group/others |
| `state_dir` | unprivileged user, created with 0700 |
| `apply_state_dir` | privileged process, 0700; not writable by the unprivileged user |
| `ipc.socket_path` | directory 0750 (group of the unprivileged user), owner = user of the process, socket 0660 |

Under Windows, the Unix permission checks do not apply; keys and directories must be restricted via ACLs to
SYSTEM/administrators or to the service account.

### pf (FreeBSD/OpenBSD)

`backend.type = "pf"`: manages only its own table (`table`, default `swarmblock`) with `/sbin/pfctl` (absolute path,
cleared environment, no shell, addresses via stdin):

* Read: `pfctl -t swarmblock -T show` (missing table = empty)
* Reconcile: `pfctl -t swarmblock -T replace -f -` (atomic, only on change)
* Dry run: only `pfctl -t swarmblock -T delete -f -`

The rule that uses the table is the administrator's responsibility, e.g. in `/etc/pf.conf`:

```
table <swarmblock> persist
block in quick from <swarmblock>
```

FreeBSD: two `rc.d` scripts from `packaging/freebsd/` to `/usr/local/etc/rc.d/` (mode 755), and in `/etc/rc.conf`:

```
swarmblock_bouncer_agent_apply_enable="YES"   # privileged
swarmblock_bouncer_agent_enable="YES"         # unprivileged (REQUIRE: ..._apply)
```

Users and rights (recommendation):

* `_swarmblock_agent` (own user/group) for `run`: write access only to `state_dir`; its UID is set as `ipc.peer_uid` in the configuration.
* `_swarmblock_apply` for `apply-daemon` (default in the script: root). Writing the table requires access to `/dev/pf`; it can be granted to the user's group via `devfs.rules` (see the header of the script). **Note:** access to `/dev/pf` permits all pf operations, not only those on the own table. Restricting access to the own table can only be achieved with a `doas` wrapper, e.g. in `/usr/local/etc/doas.conf`
  `permit nopass _swarmblock_apply cmd /sbin/pfctl args -t swarmblock -T show`
  (one rule per action) together with a wrapper script as `backend.pfctl`. This is **not implemented** here and not tested.
* Socket directory (`/var/run/swarmblock-bouncer-agent`): owner `_swarmblock_apply`, group `_swarmblock_agent`, mode 0750.

### Windows firewall

`backend.type = "windows_firewall"`: collective rules `swarmblock-in-0000`, `swarmblock-in-0001`, ... (and
`swarmblock-out-NNNN` with `directions = ["outbound"]`), action Block, group `swarmblock`, each with at most 200
`RemoteAddress` entries. Only rules with exactly this naming scheme **and** the group `swarmblock` count as own. Rules
with scheme names but without this group are not touched and are reported as a warning; unknown `RemoteAddress` values in
own rules are logged and replaced on the next write. `powershell.exe` is called with `-EncodedCommand`, an empty
environment and fixed templates; only rule names and formatted `IpNet` addresses are variable. The `apply-daemon` must
run as Administrator/SYSTEM.

IPC under Windows: `src/ipc.rs` contains a named-pipe variant
(`ipc.socket_path = '\\.\pipe\swarmblock-bouncer-agent'`, no remote clients, first instance). It is **only sketched**
(it compiles only under Windows and has not been run). A dedicated ACL, and with it the peer check, does not exist there
(it needs `unsafe` or Windows crates). The default ACL of the creating service account applies, so a non-administrative
client presumably cannot write. Privilege separation is therefore **not effectively implemented** under Windows.
Services: e.g. two services with WinSW (`apply-daemon` as SYSTEM or a restricted account with firewall rights, `run` as a
service account without firewall rights).

## Tests and platforms

`cargo test -p swarmblock-bouncer-agent` (Linux):

* `tests/privsep.rs`: agent with a source dummy, local and real IPC (Unix socket): snapshot/delta/gap; manipulated,
  foreign-signed, wrong-zone, expired and rollback messages are discarded in the privileged process; rollback protection
  after restart; dry run; never-block/allowlist; derived protection addresses (test files for gateway/resolver); cap;
  `expires_at` cleanup without a new list; reconciliation/orphans at start; peer credentials; only typed values (wrong kind,
  address size, count, non-protobuf, oversized frame).
* Parsers for `/proc/net/route`, `netstat -rn`, `route print`, `resolv.conf`.
* Metric text and alarm logic, configuration, pf commands and the Windows rule split via an `Exec` dummy.
* Enrollment, mTLS + channel binding (foreign key, revoked agent, expired certificate, renewal, only `X25519MLKEM768`)
  against the real listener: `crates/swarmblock-bouncer/tests/agent_pull.rs`.

**Only tested on Linux; not executed:** `pfctl` and `powershell.exe` themselves, `netstat -rn`/`route print` on real
systems, FreeBSD `LOCAL_PEERCRED`, the Windows path (`cfg(windows)`, named pipe), the `rc.d` start, and the FreeBSD/Windows
builds. Platform-specific code is encapsulated with `cfg(unix)` or `cfg(windows)`. `aws-lc-rs` requires a C compiler and
CMake on these targets.

## Known limits

* Windows: no effective privilege separation (see above).
* pf: rights limited to the own table are reachable only via a `doas` wrapper that is not shipped; otherwise `/dev/pf` grants all pf rights.
* The agents' pull listener is on its own port (`[agent_pull]`), separate from the token endpoint `[pull]` (the channel binding must happen before HTTP).
* After `enroll`, `pull.url` points to the endpoint of the token; the host must be listed in the `server_names` of the remote bouncer, otherwise the certificate check fails.
