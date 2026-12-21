# ADR-0012: Diversity-based quorum and trust model

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

An IP must not be blocked globally because of a few failed attempts, spoofed source addresses, or a single malicious or compromised participant. Question: how are observations counted and weighted, how many independent participants are needed for a decision, and how is trust built and lost?

## Decision Drivers

* An IP must not be blocked globally because of a few failed attempts, spoofed source addresses, or a single malicious or compromised participant (TECH_STACK.md §5)
* Sybil protection: many new identities are not many independent observers (TECH_STACK.md §5.4)
* One client's contribution is saturated, so repeated reports from one client barely raise the score (TECH_STACK.md §5.3)
* UDP sources are excluded because their source IPs are forgeable (TECH_STACK.md §5.1)
* Residual risks are mitigated through diversity, TTL and prefix handling (TECH_STACK.md §5.1)
* A burst by an attacker must not take effect immediately (TECH_STACK.md §5.3)

## Considered Options

* Diversity-based quorum with trust weighting, zone-size-dependent `k`, and peer and community quorums with independent `operator_id` values (chosen)
* Volume-based thresholds (rejected: "diversity instead of volume")
* Mandatory community lists (rejected: "Always proposals only, no mandatory list")
* Mandatory ASN diversity in the community quorum (rejected: "not a mandatory criterion")
* Self-service admission directly at community masters (rejected: "Self-service admission exists only via an access master")

## Decision Outcome

Chosen option: "Diversity-based quorum with trust weighting, zone-size-dependent `k`, and peer and community quorums with independent `operator_id` values".

* Scoring: the master computes a score from weighted, independent observations (`score = decay( Σ_clients min(cap, Σ w_scenario) * trust(client) )`). A decision requires `score >= T` and `distinct_clients >= k`.
* Local minimum quorum `k` scales with the zone size (clients in status `active`) through tiers with hysteresis. In small zones `k = 1` is permitted, but such decisions are `shareable = false` and never leave the zone. Decisions that arose only with the lower `k` are re-evaluated when `k` changes.
* Outgoing messages: a message that meets the full diversity quorum goes out normally. Otherwise it goes out only with `send_enabled = true` and `single_source = true`. The master alone derives `shareable` and `single_source`.
* Trust: a client starts with low trust and rises only through confirmations from another subnet (/24 for IPv4, /48 for IPv6) or another ASN, and from another operator. Trust gain is capped per period; anomalies lead to a cool-down. Peers have a manually assigned trust tier that is adjusted automatically.
* Peer quorum: a foreign decision is adopted only if the weighted reports reach `T_peer` and at least `k_peer` independent peers or origin masters are involved. Masters of one operator count as one vote.
* Community quorum: a global decision requires at least `k_c` independent sub-masters with different `operator_id` values. ASN diversity only increases weight, and only for ASNs the receiver derives itself.
* Single sources (`single_source = true`) count only with a configurable minimum weight and never alone.
* Access master: forms its own quorum across accounts; minimum `k` of at least two independent accounts for a quorum without `single_source`. It reports to the community only with the quorum result and signed evidence.
* Community decisions are proposals with confidence and TTL, adopted by sub-masters according to their own policy.
* New participants start with low trust and low weight; self-service admission exists only via the access master.

### Consequences

* Good, because a single client cannot decide alone, and a single source cannot form a quorum (TECH_STACK.md §5.3, §5.4, §5.8)
* Good, because many new identities do not produce many independent observers (TECH_STACK.md §5.4)
* Good, because the community master does not distribute IPs from its own allowlist (search engines, CDNs, root servers, large cloud resolvers) (TECH_STACK.md §5.8)
* Good, because legitimate operators at the same hoster can form a quorum, since ASN diversity is not mandatory (TECH_STACK.md §8 no. 36)
* Neutral, because `k` changes with the zone size, and re-evaluation may expire or withdraw decisions (TECH_STACK.md §5.3)
* Neutral, because new sub-masters count little and start with low trust (TECH_STACK.md §5.4)
* Bad, because the access master's quorum details are self-declared and are secured only via the trust and false-alarm rate of its operator (TECH_STACK.md §5.8)
* Bad, because NAT/CGNAT, compromised hosts generating legitimate signals, and botnets with many real IPs are only mitigated, not solved (TECH_STACK.md §5.1)

### Confirmation

* The master alone derives `shareable` and `single_source`; they are not settable manually and are covered by the origin signature (TECH_STACK.md §5.3, §6.2)
* Changes to zone policy (`k`, tiers) are recorded in the audit log (TECH_STACK.md §5.3, §5.9)
* Repeated invalid signatures lead to throttling, trust deduction and an audit event (TECH_STACK.md §5.5)
* A client with a conspicuous false-alarm rate is automatically downgraded and an alarm is raised (TECH_STACK.md §5.4)

## Pros and Cons of the Options

### Volume-based thresholds

_No pros and cons documented._ The source documents state only the chosen principle "diversity instead of volume" (TECH_STACK.md §5.3).

### Mandatory community lists

_No pros and cons documented._ The source documents state only "Always proposals only, no mandatory list" (TECH_STACK.md §8 no. 13, §5.8).

### Mandatory ASN diversity in the community quorum

_No pros and cons documented._ The source documents state only that ASN diversity is not a mandatory criterion (TECH_STACK.md §8 no. 36).

### Self-service admission directly at community masters

_No pros and cons documented._ The source documents state only that self-service admission exists only via an access master (TECH_STACK.md §5.4).

## More Information

Sources:
* [TECH_STACK.md §5.1–5.4, §5.7, §5.8, §8 no. 8, 31, 36, 37](../en/TECH_STACK.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs: ADR-0004 Hierarchical zones and federated community without central operator; ADR-0013 Data minimization and per-connection send/receive modes; ADR-0014 Access master with self-service enrollment for small setups; ADR-0016 Allowlists, never-block and limits for manual block overrides.
