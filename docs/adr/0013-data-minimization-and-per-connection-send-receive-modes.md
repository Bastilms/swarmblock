# ADR-0013: Data minimization and per-connection send/receive modes

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Masters exchange aggregated evidence with peers and the community. The data that leaves a master must be minimal, and each peer or community connection must be able to send and receive independently. Question: which data is shared with peers and the community, and how are sending and receiving configured per connection?

## Decision Drivers

* Only IP, scenario, time and aggregate evidence are sent to peers and the community; no client IDs or host names (TECH_STACK.md §5.10)
* Raw logs remain local on the client (TECH_STACK.md §5.10)
* Retention periods are configurable (TECH_STACK.md §5.10)
* Access account data is limited to what login and notification need (TECH_STACK.md §5.10)
* A "share-only" participant must not lose weight or protection: same weight, all protective mechanisms unchanged (TECH_STACK.md §8 no. 23, §5.8)

## Considered Options

* Per-connection `send_enabled` and `receive_mode` with minimal data scope, and "share-only" as a preset (chosen)

_No alternatives are documented in the source documents._

## Decision Outcome

Chosen option: "Per-connection `send_enabled` and `receive_mode` with minimal data scope, and "share-only" as a preset".

* Sending and receiving are configured separately per peer and community connection. Sending: `send_enabled` yes or no. Receiving: `receive_mode` is `apply`, `observe` or `none`.
* `observe`: decisions are received, stored and shown in statistics and the web panel, but never distributed to clients, bouncers or peers and never enforced.
* `none`: incoming decisions and signals of this connection are discarded immediately and counted as audit or metric events.
* "Share-only" is only a preset: sending = yes, receiving = `none` or `observe`. Same weight and all protective mechanisms apply unchanged. Sending follows the rule for outgoing messages (ADR-0012) and the privacy rules below.
* Data scope towards peers and the community: IP, scenario, time and aggregate evidence (counters, time spans, number of accounts and paths; signed number of independent accounts and ASNs/subnets for access master reports). Not transmitted: client IDs, host names, raw logs. The sender appears only as master or `operator_id` key.
* Decisions with `shareable = false` never leave the zone.
* Access accounts: `login_identity` is masked in interfaces; account-to-signal assignment is kept only as long as needed for quorum and trust. On self-deletion all data, including assignments, is deleted. On removal due to abuse, only the block entry with an identity hash remains. No account data goes to the community.

### Consequences

* Good, because client IDs, host names and raw logs never leave the master (TECH_STACK.md §5.10)
* Good, because a participant can share without receiving, and the receive side is enforced at the connection level (TECH_STACK.md §8 no. 23)
* Good, because trust in the community depends only on confirmation and false-alarm rate, not on whether a participant applies lists (TECH_STACK.md §5.8)
* Neutral, because retention periods for signals, decisions, statistics and audit log are configurable (TECH_STACK.md §5.10)
* Neutral, because the access master's signed evidence is self-declared (TECH_STACK.md §5.10, §5.8)

### Confirmation

* Check order: a connection with `receive_mode = none` discards incoming messages immediately and counts them as audit or metric events, before any further checks (TECH_STACK.md §5.2, check order stage a)
* `observe` decisions are marked locally as not enforced and are never distributed (TECH_STACK.md §5.7)
* Decisions with `shareable = false` do not go out at all (TECH_STACK.md §5.3)

## Pros and Cons of the Options

### Per-connection send and receive modes with minimal data scope

* Good, because client IDs, host names and raw logs are not transmitted (TECH_STACK.md §5.10)
* Good, because "share-only" is available as a preset without weakening protection (TECH_STACK.md §8 no. 23)

## More Information

Sources:
* [TECH_STACK.md §5.10, §8 no. 5, 23](../en/TECH_STACK.md)
* [TECH_STACK.md §5.2, §5.3, §5.7, §5.8](../en/TECH_STACK.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0012 Diversity-based quorum and trust model; ADR-0014 Access master with self-service enrollment for small setups; ADR-0004 Hierarchical zones and federated community without central operator.
