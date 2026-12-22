# ADR-0015: Admin authentication and role-based authorization

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

The master exposes an admin API used by humans (web panel, CLI) and scripts. The question is how administrators authenticate and which permissions they get, so that zone-level administration is separated from master-wide administration.

## Decision Drivers

* Small setups need a simple login method (local users)
* Zone-scoped roles must see and change only the data of their zones
* Every admin endpoint must be checked server-side
* Protection against password guessing and session misuse
* Post-quantum relevance of the authentication method

## Considered Options

* "Local users with password and TOTP, optional OIDC, API tokens for CLI, scoped role model" (chosen)

_No alternatives are documented in the source documents._

## Decision Outcome

Chosen option: "Local users with password and TOTP, optional OIDC, API tokens for CLI, scoped role model", because local users suit small setups, OIDC is available as an option, and roles are scoped so that zone-level administration does not reach master-wide data. Concretely:

* **Roles:** `viewer` (read only), `operator` (decisions, overrides, client approval), `admin` (peers, zones, configuration, users). Each role assignment applies to a scope: one zone (for example `operator@zone-a`) or master-wide.
* **Local users:** password hashed with `argon2` (Argon2id) plus TOTP with `totp-rs`, intended for small setups.
* **OIDC (optional):** `openidconnect` with authorization code and PKCE. Status 2026-12-22: not yet implemented for the admin panel (planned, see STATUS.md); OIDC exists only for the access portal.
* **CLI/scripts:** API tokens with at least 256 bits of randomness, stored as a `blake3` hash, compared in constant time, bound to role and scope, with an expiry date.
* **Browser sessions:** cookies `HttpOnly`, `Secure`, `SameSite=Strict`, plus CSRF protection.
* **Access accounts:** master-wide resource; suspension, removal and approval of new registrations only by master-wide `admin`.

### Consequences

* Good, because zone-scoped roles see and change only data of their zone(s)
* Good, because every endpoint checks minimum role and scope server-side, and the panel, CLI and REST API use the same check
* Good, because login attempts are rate limited with backoff per account and per real client IP
* Good, because API tokens are stored only as hashes
* Good, because password hashing and TOTP are not affected in any relevant way by quantum attacks
* Good, because rejection reasons with concrete IPs are visible only from `operator` upwards, while `viewer` sees only aggregated counters
* Bad, because the browser login to the web panel is only best-effort post-quantum protected (limitation of the transport)
* Neutral, because cross-site operation is not supported (`SameSite=None` is not permitted), and CORS with credentials is limited to explicitly configured origins of the same site

### Confirmation

Every endpoint of the admin API is assigned a minimum role and a scope, and both are checked server-side (TECH_STACK.md §5.9). All write operations, including the dry-run switch, are recorded in `audit_events` (TECH_STACK.md §5.9).

## Pros and Cons of the Options

### Local users with password and TOTP, optional OIDC, API tokens for CLI, scoped role model

Chosen option as described above.

* Good, because zone-scoped roles limit access to the zone's data
* Good, because password hashing and TOTP are not affected in any relevant way by quantum attacks
* Good, because OIDC is available as an option with authorization code and PKCE
* Bad, because the browser login to the web panel is only best-effort post-quantum protected

## More Information

Sources:

* [TECH_STACK.md §5.9, §8 no. 11, 22](../en/TECH_STACK.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs:

* ADR-0007: gRPC data path, REST admin API and signed blocklist distribution
* ADR-0014: Access master with self-service enrollment for small setups
* ADR-0016: Allowlists, never-block and limits for manual block overrides
* ADR-0017: Dry-run mode for clients, bouncers, zones and master
* ADR-0018: Observability and optional web panel
