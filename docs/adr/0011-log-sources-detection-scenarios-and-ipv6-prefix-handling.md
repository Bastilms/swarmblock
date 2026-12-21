# ADR-0011: Log sources, detection scenarios and IPv6 prefix handling

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Clients detect attacks from log data on the host and from containers. Signals must not be forgeable through UDP or log injection, scenarios must be safe to load, and IPv6 addresses must be counted and blocked at a sensible granularity. Question: which log sources are read, how are detection scenarios defined and distributed, and how are IPv6 addresses handled?

## Decision Drivers

* Signals from UDP are trivially forgeable (reflection), so UDP-based services yield no signals (TECH_STACK.md §5.1)
* Container logs often contain attacker-controlled content (TECH_STACK.md §5.1)
* Docker socket is root-equivalent and must not be in the parser process (TECH_STACK.md §2.2)
* Scenarios as data, not code; `regex` runs in linear time (no ReDoS) (TECH_STACK.md §2.2)
* Single failed attempts (typos) must not trigger a signal; scenarios describe behavior (TECH_STACK.md §5.1)
* Log offsets must survive rotation and restarts (TECH_STACK.md §2.2)

## Considered Options

* Log sources: files (`notify` + own offset tracker), journald via subprocess, syslog over TCP only, Docker and Kubernetes container logs; signed, anchored scenarios; per-scenario IPv6 handling; scenario distribution via master-signed packages (chosen)
* UDP syslog (rejected: "UDP syslog is not supported")
* Central hub for scenario distribution (rejected: "No hub")
* Docker logs read from the log files of the Docker log driver, as an alternative to `bollard` (named as an alternative in the source documents; not chosen)

## Decision Outcome

Chosen option: "Log sources: files, journald, syslog over TCP only, Docker and Kubernetes container logs; signed, anchored scenarios; per-scenario IPv6 handling; scenario distribution via master-signed packages".

* Files: read with `notify` (inotify) and an own offset tracker (rotation, truncation, persistent offsets). Log sources are read only if owner and rights are checked.
* Journald: `journalctl -o json --follow` as subprocess, started without a shell and with fixed arguments.
* Syslog: TCP only, from configured sender IPs (allowlist); TLS (RFC 5425) with the sender's client certificate is recommended; parsing with `syslog_loose`; ingest rate limit per sender. Unlisted senders are discarded.
* Container logs: Docker via `bollard` only in a separate, minimally privileged log-reading process (`swarmblock-docker-reader`), which passes only log streams to the unprivileged parser via local IPC. Kubernetes via `kube` with its own ServiceAccount and RBAC limited to `get`/`list`/`watch` on `pods` and `pods/log`.
* Scenarios: TOML (ARCHITECTURE.md §4; TECH_STACK.md §2.2 names "YAML/TOML") via `serde`, signed by the master key as a package (`scenario_package`) with version rollback protection. Patterns must be anchored (`^…$`); the IP comes only from the group `ip`; lines with control characters are discarded. Compiled regex size is limited via `regex::RegexBuilder::size_limit`.
* Scenario distribution: standard scenarios are signed in the release; own scenarios are stored by the admin on the master, which distributes them signed to its clients. There is no hub.
* IPv6: counting per scenario is configurable and counts per /64 by default instead of per single address. The scenario determines whether a single address or the /64 is blocked. Prefix aggregation to /64 only with many single IPs in the same prefix and a raised threshold; never automatic blocking of larger networks.

### Consequences

* Good, because UDP syslog is excluded, so source IPs cannot be forged through UDP (TECH_STACK.md §2.2, §5.1)
* Good, because the `regex` engine runs in linear time (TECH_STACK.md §2.2)
* Good, because the Docker socket stays out of the parser process (TECH_STACK.md §2.2)
* Good, because offsets are kept across rotation and restarts (TECH_STACK.md §2.2)
* Bad, because syslog without TLS counts only as a source with reduced trust: no local immediate block, signals only with reduced weight (configurable) (TECH_STACK.md §2.2, §5.1)
* Bad, because the IP allowlist over TCP does not authenticate securely against network proximity (ARP spoofing, relays) (TECH_STACK.md §2.2)
* Bad, because known residual risks remain: attackers behind the same NAT/CGNAT as a victim, compromised hosts generating legitimate signals, and botnets with many real IPs (TECH_STACK.md §5.1)
* Neutral, because local immediate blocks are triggered only for scenarios marked `unambiguous` on the host that detected the attack (ARCHITECTURE.md §4)

### Confirmation

* Scenario packages are checked against the pinned hybrid key before loading, independent of the distribution path (TECH_STACK.md §2.2)
* Scenario code location: `scenario.rs`; source code location: `crates/swarmblock-client/src/source/` (ARCHITECTURE.md §4)
* IPs are extracted only from anchored fields of the respective service log; for journald, trustworthy fields such as `_PID`, `_SYSTEMD_UNIT` and `_UID` are used for the origin check (TECH_STACK.md §5.1)
* Docker/Kubernetes container logs are read only from locally configured containers or pods (TECH_STACK.md §5.1)

## Pros and Cons of the Options

### UDP syslog

* Bad, because source IPs and content are forgeable with UDP (TECH_STACK.md §5.1)

### Central hub for scenario distribution

_No pros and cons documented._ The source documents state only "No hub" (TECH_STACK.md §8 no. 17).

### Docker logs from the log driver's log files

_No pros and cons documented._ The source documents name this only as an alternative to `bollard` (TECH_STACK.md §2.2).

## More Information

Sources:
* [TECH_STACK.md §8 no. 9, 16, 17, 19, 20](../en/TECH_STACK.md)
* [TECH_STACK.md §2.2, §5.1](../en/TECH_STACK.md)
* [ARCHITECTURE.md §4](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0010 Linux client with privilege-separated enforcer and remote bouncer; ADR-0012 Diversity-based quorum and trust model.
