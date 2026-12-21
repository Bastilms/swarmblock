# ADR-0004: Hierarchical zones and federated community without central operator

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

swarmblock has clients, masters, peers, community masters and remote bouncers. How are they organized? Which unit does a master manage, how are masters connected across operators, and who admits new sub-masters and clients?

## Decision Drivers

* A zone is the unit for diversity and threshold logic and carries its own policy, quorum and allowlist (TECH_STACK.md §1.1)
* Tenant separation, e.g. per customer or site (§2.3)
* Each layer decides for itself: foreign decisions are inputs, not commands (§1.3, principle 2)
* No single point of trust (§1.3, principle 3)

## Considered Options

* "Federated community: several equal community masters from different operators peer with each other, without central operator" (chosen)
* "Central community operator"

## Decision Outcome

Chosen option: "Federated community: several equal community masters from different operators peer with each other, without central operator", because the source documents define the community as federated with no central operator (§1.1, §8 no. 3).

The hierarchy as decided:

* **Zones:** a master manages one or more zones, default one; a zone is a logical group of clients of one master (§1.1). Multiple zones per master is a concept decision (§8, "further concept decisions").
* **Sub-masters and community masters:** a sub-master is a normal master connected to a community master; community and sub-masters use the same binary with a different role (§1.1).
* **Admission at community level:** vouching by an existing participant plus approval by the community operator, who assigns the `operator_id`; start with low trust (§8 no. 4).
* **Community to sub-master:** consensus decisions are proposals only, with no mandatory list (§8 no. 13; §1.3 community downstream).
* **Client approval:** new clients are `pending` after enrollment; approval leads to `active`, suspension to `suspended` (§2.3; §8, "further concept decisions").
* **Small setups:** may join via an access master instead of their own community membership (§8 no. 4 and no. 32; see ADR-0014).

### Consequences

* Good, because zones give tenant separation with their own policy, quorum and allowlist (§1.1, §2.3)
* Good, because sub-masters are never forced to apply a community list (§8 no. 13)
* Neutral, because pinning between peers is bilateral only; origin keys of non-adjacent masters are verified against the hybrid-signed key directory of the admitting community master (§2.4)
* Neutral, because small setups can alternatively join via an access master (§8 no. 32)

### Confirmation

Peer offers (master ID, endpoint, CA certificate, hybrid public key, fingerprints) are public, and their authenticity is ensured by comparing the fingerprints out of band (ARCHITECTURE.md §5). Only pinned, enabled and non-revoked peers are accepted (ARCHITECTURE.md §5, sequence diagram).

## Pros and Cons of the Options

### Federated community: several equal community masters, without central operator (chosen)

* Good, because zones separate tenants with their own policy, quorum and allowlist
* Good, because no single operator is required for the community (§1.1)
* Neutral, because pinning is bilateral and needs a key directory for non-adjacent origins (§2.4)

### Central community operator

_No pros and cons documented._

Not chosen; the source documents state that there is no central operator (§1.1, §8 no. 3).

## More Information

* [TECH_STACK.md §1.1–1.3, §2.3, §2.4, §8 no. 3, no. 4, no. 13](../en/TECH_STACK.md)
* [ARCHITECTURE.md §2, §5](../en/ARCHITECTURE.md)
* Decision table as of 2026-12-18 (TECH_STACK.md §8).
* Related: ADR-0009: Internal CA per master and abstract key store; ADR-0012: Diversity-based quorum and trust model; ADR-0014: Access master with self-service enrollment for small setups
