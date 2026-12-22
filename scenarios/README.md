English | [Deutsch](README.de.md)

# Scenarios

The client daemon (`swarmblock-client daemon`) starts only with a **scenario package signed by the master key**. The
package comes from the file that `scenario_package` names in `client.toml`. Without that setting, the client uses the
package that the master sends through the stream, stored as `state_dir/scenarios.pkg`. A configured file is reloaded
without a restart, on `SIGHUP` or when the file changes (checked every 2 seconds).

This directory contains the standard scenarios (`default.toml`, the source) and describes how to adapt, sign and
distribute them.

## Quick start

```sh
# Sign the standard scenarios; the keystore passphrase is read as for the other master commands
swarmblock-master scenario sign -config /etc/swarmblock/master.toml -in scenarios/default.toml -out scenarios.pkg

# Verify the package with the master key (the same signature and format checks as the client)
swarmblock-master scenario verify -config /etc/swarmblock/master.toml -in scenarios.pkg
```

| Command | Flags | Meaning |
|---|---|---|
| `scenario sign` | `-config` (required), `-in` (TOML source, required), `-out` (package, required), `-version` (optional) | Parses the source, signs it and writes the package |
| `scenario verify` | `-config` (required), `-in` (package, required) | Checks the hybrid signature and the content, prints `ok: version V, N scenarios` |

`swarmblock-master` without arguments prints the usage of all commands. `-version` is optional and is explained under
"Versions".

`sign` parses the source with the code the client uses (`internal/scenario`), signs the package hybrid (Ed25519 AND
ML-DSA-65, context `swarmblock-scenarios-v1`) with the master signing key, and writes the output atomically (temporary
file, rename; mode 0644, since the package is public, not secret). Before it writes, it refuses a version that is not
newer than the version of a valid package already in `-out`. `sign` does not write an audit entry, and it does not
check the new file again; `verify` does the check.

## Format

The input file contains only `[[scenario]]` tables. The package header (`version` and the signing time) is set by the
tool; unknown fields, including `version` and `issued_at` in the input, are rejected.

| Field | Required | Meaning / limits |
|---|---|---|
| `name` | yes | `[a-z0-9-]{1,64}`, unique within the package |
| `description` | yes | at most 256 characters, no control characters |
| `sources` | yes | 1 to 16 of `journald:<unit>` (unit name, for example `sshd`), `file:<absolute-path>` (without `..`), `syslog:<program>`, `docker:<name>`, `k8s:<name>`; program and container names match `[A-Za-z0-9._-]{1,48}`. `docker:` and `k8s:` correspond to `source_name` in `[sources.docker]` and `[sources.kubernetes]` of the client and are separate from `syslog:`. |
| `patterns` | yes | 1 to 32 regular expressions, each at most 2048 characters, see below |
| `ip_field_trust` | yes | `structured` (fixed column or journald field) or `free_text` (free text) |
| `transport` | no | `tcp` (default). Any other value, including `udp`, is rejected. |
| `requires_tcp_handshake` | yes | `true`: the service logs only after a completed TCP handshake |
| `protocol` | yes | `[a-z0-9-]{1,32}`, included in the evidence |
| `threshold` | yes | 1 to 10000 events ... |
| `window_secs` | yes | ... within 1 to 86400 seconds |
| `severity` | yes | 0 to 10 (the master's scale) |
| `xff` | no | `true`: group `xff` is evaluated (only trusted proxies, client configuration) |
| `distinct_users` / `distinct_paths` | no | 1 to `threshold`; requires group `user` or `path` in every pattern |
| `unambiguous` | no | `true`: the scenario may cause the local immediate block (default `false`), see below |
| `ipv6_scope` | no | `slash64` (default) or `single` |

The package and the input may be at most 1 MiB in size and contain at most 256 scenarios.

### Regular expressions

* Every pattern must start with `^` and end with `$`; it is compiled as `\A(?:...)\z`.
* The group `ip` is mandatory. The groups `user`, `path` and `xff` are allowed; other group names are rejected. The IP
  comes exclusively from group `ip`.
* The Go `regexp` package (RE2 syntax) runs in linear time: there is no backtracking risk. It has no lookaround and no
  backreferences. Limits: 2048 characters per pattern; the expanded size of one pattern is limited to 256K nodes, so
  nested repetitions such as `(a{1000}){1000}` are refused.
* In TOML, use literal strings with single quotes (`'...'`); then backslashes stay unchanged.
* The detector discards lines that contain `\n`, `\r` or NUL, lines longer than 16 KiB, and match fields with control
  characters.

### Writing your own scenarios

1. Collect real log lines (matches and non-matches).
2. Anchor the IP group so that attackers cannot shift it: variable, attacker-controllable parts (user name, PTR name,
   path, User-Agent) come *before* the fixed end of the line and are matched greedily, so that the IP last written by the
   service applies (example: `Invalid user x from 1.2.3.4 port 22 from 5.6.7.8 port 4444` yields `5.6.7.8`).
3. Choose threshold and window conservatively (many users share NAT addresses).
4. Set `unambiguous = true` only for truly unambiguous cases. The client gives an immediate local block only if all of
   these hold: `requires_tcp_handshake = true`, `ip_field_trust = "structured"`, the line comes from a local,
   permission-checked source (file, journald) and not from `X-Forwarded-For`, and the per-IP limit of immediate blocks is
   not used up. Free-text lines can never trigger an immediate block.
5. Add tests (model: `internal/scenario/scenario_test.go`) and validate with `scenario sign`: a severity above 10, an
   unanchored regex and similar errors already fail there.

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

* The access-log scenarios expect the format `combined` and the paths `/var/log/nginx/access.log`,
  `/var/log/apache2/access.log`, `/var/log/httpd/access_log`. Adjust deviating paths or formats in a copy of the file.
* The IP is the first column (`$remote_addr`). Behind a reverse proxy this is the proxy address: never set
  `unambiguous = true` there. If needed, write your own scenarios with `xff = true` and configured trusted proxies.
* `http-auth-flood` has no immediate block by default. Set `unambiguous = true` only in a copy of the file if the web
  server is reached directly by the clients (no reverse proxy, load balancer or CDN in front) and users do not share a
  NAT address.
* The access-log patterns count only `POST` to exact paths (optionally with a query). `$remote_user` may contain spaces,
  quotation marks or an IP; the IP always comes from column 1.
* SSH, Postfix and Dovecot scenarios read journald messages (without syslog prefix). Anyone reading `/var/log/auth.log`
  or similar must extend the patterns with the prefix.
* Private, loopback, CGNAT and link-local addresses, as well as the allowlists, are never counted.

## Versions and rollback protection

* The default version of `scenario sign` is the current Unix time in seconds, so a later package gets a higher version
  automatically. `-version N` sets it explicitly.
* The client stores the last accepted version in its state directory and rejects a package with a lower version
  (rollback protection). An equal version is accepted. Once a high explicit version has been distributed, every later
  package needs at least that version, so use `-version` only with care.
* A package is accepted only if its key ID and hybrid signature match the client's pinned master key. A package from
  another master, or a modified package, is rejected.

## Distribution to clients

1. **By the master.** The admin API (`PUT /api/v1/scenarios`, role `admin` with master scope) and
   `swarmblockctl scenario set <file>` take a TOML source, check it with the same parser as `scenario sign`, sign it as the
   next package and store it. The version is the previous version plus one, so no `-version` is needed here. A source that
   does not parse is refused with the parser's message, and the package in force stays. `GET /api/v1/scenarios` and
   `swarmblockctl scenario show` report version, issue time and scenario names. The stream sends the package to every
   client that has no `scenario_package` setting (once per version). The client stores it as `state_dir/scenarios.pkg`
   and uses it at once; it is loaded again at the next start. Each change is audited as `scenarios.set`.
2. **As a local file (the working path).** Copy the package to the path that `scenario_package` names, for example
   `/etc/swarmblock/scenarios.pkg`. To replace it atomically, copy to `scenarios.pkg.new` first, then rename it with
   `mv`. The file must not be writable by group or others: the daemon refuses it otherwise.
3. **Reload without restart.** `systemctl reload swarmblock-client` sends `SIGHUP` (the unit runs `kill -HUP
   $MAINPID`). The daemon also checks the file every 2 seconds and reloads when the content changes.
4. A reload checks the package the same way as the start: size, key ID, hybrid signature, content, and rollback
   protection (version not lower than the stored one). If a check fails, the previous set stays active and the log shows
   `scenario reload rejected, keeping the current scenarios` (ERROR). On success the stored version is raised first, then
   the new set takes effect; the log shows `reloaded scenarios` with `count` and `version`.
5. The sources are set in `[sources]` of `client.toml`; a reload does not change them. A scenario for a source that the
   client does not read never matches. Changes to the configuration need a restart.
6. At the start the log shows `loaded scenarios` with `count` and `version`. An invalid configured package prevents the
   start; the stored package is checked in the same way.
