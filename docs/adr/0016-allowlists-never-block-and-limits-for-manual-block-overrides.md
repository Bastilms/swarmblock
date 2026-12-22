# ADR-0016: Allowlists, never-block and limits for manual block overrides

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Automatic decisions and manual overrides can block IP addresses. Without protection, a block could hit the master, the operator's own infrastructure, or the enforcer's own host, or could cover very wide networks. The question is how allowlists, never-block sets and limits for manual overrides are defined and enforced.

## Decision Drivers

* The master, its own infrastructure and the enforcer must never be blocked (self-lockout prevention)
* Private, reserved and special-purpose networks are never blocked
* Automatic decisions must not cover larger networks
* Only `admin` may set wide manual blocks, with audit and limits
* Allow overrides and allowlist changes must take effect at once

## Considered Options

* "Layered allowlists, never-block sets and limits for manual overrides" (chosen)

_No alternatives are documented in the source documents._

## Decision Outcome

Chosen option: "Layered allowlists, never-block sets and limits for manual overrides", because it prevents self-lockout, keeps automatic blocks narrow, and restricts wide manual blocks to `admin` with audit, mandatory TTL and caps. Concretely:

* **Built-in never-block set** (always active, cannot be disabled): loopback, RFC 1918, link-local, CGNAT, ULA, multicast, documentation networks, reserved ranges.
* **Enforcer:** additionally master endpoints (at least one is mandatory), own interface addresses, default gateway and DNS resolvers, and the local allowlist.
* **Master:** global and zone-specific allowlists. `operator` may add at most /24 (IPv4) or /64 (IPv6); wider only `admin`, with a reason. Hard floor of /16 or /32 for all roles.
* **Master, additionally never blocked:** admin and management networks, addresses of configured peers and community masters, and addresses of the zone's own active clients.
* **Distribution:** the zone's master allowlist reaches clients, bouncers and bouncer agents in the signed snapshot or delta. Recipients discard overlong or invalid allowlists (at most 2,000 entries) entirely.
* **Block scope:** never automatically wider than /24 (IPv4) or /64 (IPv6). Wide admin blocks (`override_class = admin_wide`) need a hybrid-signed `audit_id`, a mandatory reason and a mandatory TTL with cap, and are limited by a configurable cap on the number of wide blocks.
* **Overlap:** the enforcer or bouncer splits the prefix and blocks all sub-prefixes except the protected addresses. Sub-prefixes count against the caps.
* **Retroactive never-block:** when the protected set of a zone changes, existing active block decisions are adjusted.
* **Forwarding:** wide admin blocks are never passed on to peers or the community; manual blocks up to /24 or /64 go out only with `single_source = true` when `send_enabled` is set.

### Consequences

* Good, because never-block and allowlist always apply, including to manual blocks
* Good, because automatic decisions never block networks wider than /24 or /64
* Good, because wide admin blocks require audit, reason, mandatory TTL and caps, and the floor cannot be set wider
* Good, because a compromised key that connects from changing addresses cannot lift existing blocks: a changed client address protects only new blocks
* Good, because the master shows the cut-out ranges when a manual block is created
* Bad, because if the client address table is full (100,000 entries), a client address cannot be recorded and remains unprotected; the master reports this as an alarm (limitation)
* Bad, because protection follows the last seen source address, so a client alternating between two addresses (dual stack, NAT) is protected only at the current one (limitation)
* Bad, because an allowlist change that would split an `admin_wide` block into too many parts is rejected with HTTP 422 (`admin_block_fragmented`)
* Neutral, because large changes to external known-service lists (CDNs, crawlers) are not adopted automatically and require operator confirmation

### Confirmation

The master checks manual blocks at creation against the global/zonal allowlist and the never-block entries. The enforcer or bouncer agent enforces the same checks itself before each write, without an IPC flag (TECH_STACK.md §8 no. 47, §2.10 "Validation"). Splits and rejections are reported to the master (metric and status). Audit alarm `alarm.admin_wide_block_kept` and audit entries are written as described (ARCHITECTURE.md §6.6).

## Amendment (2026-12-22)

Amended 2026-12-22: the lists of known services (`[[known_services]]`: CDNs, search-engine crawlers, root servers) may be wider than the /16 (IPv4) and /32 (IPv6) floor, down to /8 and /19, because an operator confirms the first list and every large change. A change is large when more than 20 % of its entries, or of the covered space of one address family, moves against the last list an operator confirmed. Measured against that baseline, the 20 % rule bounds the total drift (including rotation) until the next confirmation, so small automatic changes cannot add up unnoticed. Automatic small changes are adopted and audited, and they count as authenticated data in the sense of ADR-0022.

## Pros and Cons of the Options

### Layered allowlists, never-block sets and limits for manual overrides

Chosen option as described above.

* Good, because self-lockout is prevented by never-block sets derived locally and by the master's own endpoints
* Good, because overrides are limited to `admin` for wide blocks, with audit and caps
* Good, because the protection is enforced at the enforcer and bouncer as well as at the master
* Bad, because the client address table has a fixed limit (100,000 entries) and protection follows only the last seen address

## More Information

Sources:

* [TECH_STACK.md §5.5, §5.6, §8 no. 12, 35, 45, 46, 47](../en/TECH_STACK.md)
* [ARCHITECTURE.md §6.6](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs:

* ADR-0010: Linux client with privilege-separated enforcer and remote bouncer
* ADR-0011: Log sources, detection scenarios and IPv6 prefix handling
* ADR-0013: Data minimization and per-connection send/receive modes
* ADR-0015: Admin authentication and role-based authorization
* ADR-0017: Dry-run mode for clients, bouncers, zones and master
