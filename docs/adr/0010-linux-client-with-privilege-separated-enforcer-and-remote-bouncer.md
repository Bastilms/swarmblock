# ADR-0010: Linux client with privilege-separated enforcer and remote bouncer

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Blocks must be enforced on the hosts that are attacked, and also on targets such as reverse proxies, WAFs, cloud firewalls and appliances, as well as on FreeBSD and Windows hosts. Question: where is enforcement implemented, which process holds the network privileges, and how are targets without a remote API reached?

## Decision Drivers

* Local enforcement is limited to nftables, iptables/ipset and ufw (TECH_STACK.md §2.2)
* Errors in parser or network code must not lead to root privileges (TECH_STACK.md §2.2, ARCHITECTURE.md §6.3)
* Protection without waiting for the master quorum, without touching the master's decision authority (TECH_STACK.md §2.2, local immediate block)
* Problems during introduction become visible without blocking connections (dry run, TECH_STACK.md §2.2)
* The client must never block itself, its own master, or critical network infrastructure (TECH_STACK.md §2.2)
* Targets without a remote API are reached without SSH push (TECH_STACK.md §8 no. 24)

## Considered Options

* Linux-only client daemon with a privilege-separated enforcer; a separate remote bouncer for targets with a remote API, pull endpoints for targets without one, and a read-only bouncer agent for FreeBSD and Windows (chosen)
* SSH push to targets without a remote API (rejected: "No SSH push")

## Decision Outcome

Chosen option: "Linux-only client daemon with a privilege-separated enforcer; a separate remote bouncer for targets with a remote API, pull endpoints for targets without one, and a read-only bouncer agent for FreeBSD and Windows".

* Client: the daemon runs only on Linux. Enforcement uses the trait `Enforcer` with implementations for nftables, iptables/ipset (legacy) and ufw.
* Daemon (`swarmblock` user, no capabilities, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`): parses logs and talks to the master.
* Enforcer (`CAP_NET_ADMIN`, only `AF_UNIX AF_NETLINK`, no IP network): accepts only typed single addresses for immediate blocks and signed master messages passed on unchanged. It checks key, signature, zone, version (rollback) and `valid_until` itself, and applies its own never-block set and allowlist. No flag weakens these checks.
* Local immediate block: for clear local attacks the client blocks immediately via the `Enforcer` with a short TTL and reports the signal to the master in parallel. The block applies only on this host and is never passed on to other clients or peers.
* Remote bouncer (`swarmblock-bouncer`, same codebase): targets with a remote API are OPNsense/pfSense, Cloudflare and AWS WAF. Reverse proxies (nginx, Traefik, Envoy) fetch the blocklist from the remote bouncer via plugin or file/HTTP provider. BSD pf and the Windows firewall are served by a read-only bouncer agent on the target host. The bouncer agent is the only binary for FreeBSD and Windows.

### Consequences

* Good, because a failure in the daemon does not lead to root privileges (ARCHITECTURE.md §6.3)
* Good, because a compromised parser cannot pass wide CIDRs or networks containing master, gateway or DNS addresses (TECH_STACK.md §2.2)
* Good, because the client protects itself through the automatically derived never-block set (TECH_STACK.md §2.2)
* Good, because a compromised remote bouncer cannot inject or remove blocks, only withhold lists until `valid_until` (TECH_STACK.md §2.10)
* Bad, because client enforcement is limited to nftables, iptables/ipset and ufw; appliances, WAFs and proxies require the remote bouncer (TECH_STACK.md §2.2, §2.10)
* Bad, because targets with a remote API (OPNsense/pfSense, Cloudflare, AWS WAF) cannot check the master signature themselves; there the remote bouncer is a trusted component (TECH_STACK.md §2.10)
* Bad, because a bouncer that fails without restarting leaves its entries in place until the next cleanup (TECH_STACK.md §2.10)
* Bad, because the local immediate block protects only the host it runs on and cannot influence other participants (TECH_STACK.md §5.5)
* Neutral, because on hosts with Docker, the enforcer also sets blocks in `DOCKER-USER` (iptables) or the corresponding nftables forward hook (TECH_STACK.md §2.2)

### Confirmation

* The enforcer checks key, signature, zone, version and `valid_until` before every entry, using its own never-block set and allowlist (ARCHITECTURE.md §4, §6.3)
* The IPC socket is `0660` with an `SO_PEERCRED` check against `ipc.peer_uid`/`peer_gid` (ARCHITECTURE.md §6.3)
* Bouncer agents check the hybrid master signature against the pinned key and enforce the same limits as the enforcer before every write to the target (TECH_STACK.md §2.10)
* Metric and alarm "bouncer out of sync" for targets without native TTL (TECH_STACK.md §2.10)

## Pros and Cons of the Options

### Linux-only client daemon with privilege-separated enforcer and remote bouncer

* Good, because privilege separation limits the impact of parser and network errors (TECH_STACK.md §2.2)
* Good, because the remote bouncer covers targets that the client cannot enforce on (TECH_STACK.md §2.10)
* Bad, because appliances, WAFs and proxies are a separate binary to deploy (TECH_STACK.md §2.10)

### SSH push to targets without a remote API

_No pros and cons documented._ The source documents state only "No SSH push" (TECH_STACK.md §8 no. 24). The chosen pull endpoint and bouncer agent are the documented alternative (TECH_STACK.md §2.10).

## More Information

Sources:
* [TECH_STACK.md §2.2, §2.10, §8 no. 2, 24, and "Further concept decisions" (local immediate block)](../en/TECH_STACK.md)
* [ARCHITECTURE.md §4, §6.3](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0011 Log sources, detection scenarios and IPv6 prefix handling; ADR-0016 Allowlists, never-block and limits for manual block overrides; ADR-0017 Dry-run mode for clients, bouncers, zones and master; ADR-0009 Internal CA per master and abstract key store.
