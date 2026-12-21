English | [Deutsch](README.de.md)

# Scenarios

The client daemon (`swarmblockd`) starts only with a **scenario package signed by the master key** (`scenario_package` in the client configuration) and reloads it on `SIGHUP` or when the file changes, without a restart. This directory contains the standard scenarios (`default.toml`, source) and describes how to adapt, sign and distribute them.

## Quick start

```sh
# Build and sign a package from the standard scenarios (keystore passphrase as for the other master subcommands)
swarmblock-master scenario sign --config /etc/swarmblock/master.toml \
    --input scenarios/default.toml --output scenarios.pkg

# Verify the package (same rules and signature check as on the client)
swarmblock-master scenario verify --config /etc/swarmblock/master.toml --input scenarios.pkg
```

`sign` validates the input with **exactly the code of the client** (crate `swarmblock-scenario`, which the client also uses), signs it hybrid (Ed25519 + ML-DSA-65, context `swarmblock-scenario-set-v1`) with the master signing key, checks the finished package once more like a client, records `scenario.signed` in the audit log (if the audit fails, no file is written), and writes the output atomically (temp file, fsync, `rename`; mode 0644, since the package is publicly verifiable, not secret).

## Format

The input file contains only `[[scenario]]` tables. `version` and `issued_at` are set by the tool as a header in front of them; if either of them is in the input, the input is rejected.

| Field | Required | Meaning / limits |
|---|---|---|
| `name` | yes | `[a-z0-9-]{1,64}`, unique within the package |
| `description` | yes | at most 256 characters, no control characters |
| `sources` | yes | 1 to 16 of `journald:<unit>` (without `.service`), `file:<absolute-path>` (without `..`), `syslog:<program>`, `docker:<name>`, `k8s:<name>` (`<name>` like the syslog program name: `[A-Za-z0-9._-]{1,48}`; `docker:`/`k8s:` correspond to `source_name` in `[sources.docker]`/`[sources.kubernetes]` of the client and are separate namespaces from `syslog:`; older clients reject packages with these source types) |
| `patterns` | yes | 1 to 32 regexes, each at most 2048 characters, see below |
| `ip_field_trust` | yes | `structured` (fixed column/field) or `free_text` (free text) |
| `requires_tcp_handshake` | yes | service logs only after a completed TCP handshake |
| `protocol` | yes | `[a-z0-9-]{1,32}`, included in the evidence |
| `threshold` | yes | 1 to 10000 events ... |
| `window_secs` | yes | ... within 1 to 86400 seconds |
| `severity` | yes | 0 to 10 (the master's scale) |
| `transport` | no | `tcp` (default); `udp` is rejected |
| `xff` | no | `true`: group `xff` is evaluated (only trusted proxies, client configuration) |
| `distinct_users` / `distinct_paths` | no | 1 to `threshold`; requires group `user` or `path` in every pattern |
| `unambiguous` | no | prerequisite for the local immediate block (default `false`) |
| `ipv6_scope` | no | `slash64` (default) or `single` |

Unknown fields are rejected. The package (and the input) may be at most 1 MiB in size and contain at most 256 scenarios.

### Regex

* Every pattern must start with `^` and end with `$`; it is compiled as `\A(?:...)\z`.
* Required group `ip`; additionally allowed are `user`, `path` and `xff`. Other group names are rejected. The IP comes exclusively from group `ip`.
* Size limits apply to the compiled regex (no backtracking risk: Rust `regex`).
* In TOML it is best to use literal strings with single quotes (`'...'`); then backslashes stay unchanged.
* The detector discards lines containing `\n`, `\r` or NUL, and match fields containing control characters.

### Writing your own scenarios

1. Collect real log lines (matches and non-matches).
2. Anchor the IP group so that attackers cannot shift it: variable, attacker-controllable parts (user name, PTR name, path, User-Agent) come *before* the fixed end of the line and are matched greedily, so that the IP last written by the service applies (example: `Invalid user x from 1.2.3.4 port 22 from 5.6.7.8 port 4444` yields `5.6.7.8`).
3. Choose threshold and window conservatively (many users share NAT addresses).
4. Use `unambiguous = true` only for truly unambiguous cases: it applies only together with `ip_field_trust = "structured"`, a local, permission-checked source (file, journald, syslog over TLS), and without `X-Forwarded-For` resolution. Free-text lines can never trigger an immediate block.
5. Add tests (model: `crates/swarmblock-master/tests/scenario_pkg.rs`) and validate with `scenario sign`: severity above 10, unanchored regex and similar errors already fail there.

## Standard scenarios (`default.toml`)

| Name | Source | Threshold / window | Severity | Immediate block |
|---|---|---|---|---|
| `ssh-failed-password` | journald `sshd`, `ssh` | 8 / 600 s | 4 | no |
| `ssh-invalid-user` | journald `sshd`, `ssh` | 10 / 600 s, >= 5 users | 5 | no |
| `ssh-preauth-scan` | journald `sshd`, `ssh` | 15 / 300 s | 3 | no |
| `http-auth-failure` | nginx/Apache access log: `POST` to specific login endpoints (`/login`, `/wp-login.php`, `/xmlrpc.php`, `/api/login`, ...) with 401/403 | 15 / 300 s | 4 | no |
| `http-auth-flood` | as above | 60 / 60 s | 6 | no (default); opt-in with `unambiguous = true` |
| `http-scanner` | nginx/Apache access log: 404 on typical attack paths (`/.env`, `/.git`, `/phpmyadmin`, ...) | 6 / 600 s, >= 3 paths | 2 | no |
| `postfix-sasl-failure` | journald `postfix`, `postfix@-` | 6 / 600 s | 5 | no |
| `dovecot-auth-failure` | journald `dovecot` | 6 / 600 s | 4 | no |

Notes:

* The access-log scenarios expect the format `combined` and the paths
  `/var/log/nginx/access.log`, `/var/log/apache2/access.log`, `/var/log/httpd/access_log`.
  Adjust deviating paths/formats in a copy of the file.
* The IP is the first column (`$remote_addr`). Behind a reverse proxy this is the proxy address: never set `unambiguous = true` there, and if needed write your own scenarios with `xff = true` and configured trusted proxies.
* `http-auth-flood` has no immediate block by default. Set `unambiguous = true` only in a copy of the file if the web server is reached directly by the clients (no reverse proxy, load balancer or CDN in front) and users do not share a NAT address.
* The access-log patterns count only `POST` to exact paths (optionally with a query). `$remote_user` may contain spaces, quotation marks or an IP: the IP always comes from column 1.
* SSH, Postfix and Dovecot scenarios read journald messages (without syslog prefix). Anyone reading `/var/log/auth.log` or similar must extend the patterns with the prefix.
* Private, loopback, CGNAT and link-local addresses, as well as the local allowlist, are never counted.

## Versions and rollback protection

* The default version of `scenario sign` is the current Unix time in seconds; later packages therefore automatically get a higher (not lower) version. `--version N` sets it explicitly.
* The client permanently remembers the last accepted version (`state_dir`) and rejects packages with a lower version (rollback protection); equal versions are allowed. Anyone who has once distributed a high explicit version must later use at least that version, otherwise newer packages are too low. Therefore use `--version` only with care.
* A package is accepted only if the key ID and hybrid signature match the client's pinned master key. A package from another master, or a modified package, is rejected: at start the daemon does not start; on reload (see below) the previous set stays active.

## Distribution to clients (currently manual)

The master does not distribute scenarios yet; that is a later step. Until then:

1. Copy the package to the client host, to the path that `scenario_package` names in the client configuration (e.g. `/etc/swarmblock/scenarios.pkg`), e.g. with `scp` followed by `install -m 0644 scenarios.pkg /etc/swarmblock/scenarios.pkg` (to replace atomically: first copy to `scenarios.pkg.new`, then `mv`).
2. Reload without restart: `systemctl reload swarmblockd` (the unit runs `kill -HUP $MAINPID`). In addition, the daemon watches the directory of the package file and reloads automatically when the file changes (events are batched for about 1 s; an atomic `mv` is detected; a package with unchanged content is skipped). A restart (`systemctl restart swarmblockd`) remains possible.
3. A reload checks the package like the start does (size, key ID, hybrid signature, content, rollback protection: version >= last accepted). If something fails (broken signature, version too low, invalid scenarios, file missing), the previous set stays active; the log shows `scenario reload rejected, keeping the current scenarios: ...` (ERROR), and `DaemonStatus::scenario_reload_failures` is incremented. On success the persisted version is raised first, then the daemon swaps the scenarios atomically; the log shows `reloaded N scenarios (version V)`.
4. Running counters (buckets) are kept for scenarios with the same **name**, even if threshold, window or patterns changed (the new values apply from the next event); counters of removed scenarios are discarded, new scenarios start at zero. Local immediate-block counters remain unchanged.
5. Not changeable by reload are the sources set in the client configuration (`[sources]`) and the trusted proxies/allowlist: a new scenario can only use sources the daemon already reads; configuration changes still require a restart.
6. At start, the log shows `loaded N scenarios (version V)`; an invalid package prevents the start (the old version remains as the rollback limit).
