# ADR-0014: Access master with self-service enrollment for small setups

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

Small setups do not run their own community. They need a way to join the federated community without their own membership. The question is how small setups obtain community access and which keys they trust.

## Decision Drivers

* Low entry hurdle for small setups
* One account equals one operator identity (`account_id`)
* Cheap Sybil accounts should be harder to create, without excluding real users
* No weakening compared to peer connections
* Trustworthy acquisition of the access-master and community-master keys, without weakening the post-quantum strength of the connection

## Considered Options

* "Self-service access master with enrollment token" (chosen)
* "Community-level admission by vouching and operator approval"
* "Manual approval of registrations"
* "Mandatory confirmation of new keys in the web account"

## Decision Outcome

Chosen option: "Self-service access master with enrollment token", because it keeps the entry hurdle low for small setups, binds each account to one operator identity, and makes cheap Sybil accounts harder without excluding real users. Concretely:

* A vouched sub-master with role `access` accepts signals from small setups. Every vouched community participant may offer one.
* Enrollment is self-service: OIDC login or a verified e-mail address. There is no manual approval.
* Immediately after login, a single-use, short-lived enrollment token bound to the account is issued. It carries the fingerprints of the access-master CA, the hybrid access-master key and the hybrid community-master key, which the small master pins. The token is redeemed via `swarmblockctl community join --token-file <path>` or stdin, never as an argument.
* The small master generates its hybrid key pair locally. New keys start with minimal weight until a configurable waiting period ends.
* Community proposals from the access master are checked by the small master against the pinned community-master key.

### Consequences

* Good, because the entry hurdle for small setups is low (no manual approval)
* Good, because one account equals one operator identity, and an abusive account can be stopped without intervening in the community
* Good, because the holder can end compromised logins or keys themselves (self-service revocation)
* Good, because the enrollment token is single use, short-lived and bound to the account
* Good, because new keys carry only minimal weight until the waiting period ends
* Good, because the access master passes the community key directory through unchanged and can withhold, but not forge or alter, proposals
* Bad, because the evidence in the community report (number of independent accounts and ASNs/subnets) is self-declared by the access master and is secured only via the trust and false-alarm rate of its operator (known limitation)

### Confirmation

Every token issuance, token redemption and key registration is reported to the account holder and written to the audit log (TECH_STACK.md §2.12). The access-master account handling is located in `access/accounts.rs` (ARCHITECTURE.md §7). Automated compliance checks are not documented in the source documents.

## Amendment (2026-12-24)

Amended 2026-12-24 for the join in the Go version (`internal/master/community_link.go`). The security check of the join showed that "can withhold, but not forge or alter" needs explicit rules, because only the messages are signed, not the answers that carry them:

- **Resync flags are ignored.** A small master ignores the resync state in an answer of the access master. Otherwise an empty answer with an end flag would withdraw every adopted community block.
- **Aggregates of the link are ignored**, because they are unsigned and an honest access master sends none.
- **The access master's CA authenticates no peer.** It is used only for connections that the small master opens.
- **Redirects are refused** by every client of the project's own protocols, because a redirect could lead to another host or to plain HTTP (ADR-0028).
- **No busy loops.** The small master pauses after every answer that is not full, and accepts a renewed certificate only if it outlasts the current one.
- **Two endpoints.** The token names the enrollment endpoint. The join answer names the client endpoint (`access.client_endpoint`, required), where messages and renewals go. The small master shows it to the administrator and writes it to the audit log.
- **Known limits, accepted.** After leaving and joining again, community blocks that were adopted before are not adopted again until they expire. A disabled link does not renew its certificate.

Tests: `internal/master/community_link_test.go`, `internal/master/community_link_security_test.go` and `redirect_test.go` in `internal/peer`, `internal/session` and `internal/access`.

## Pros and Cons of the Options

### Self-service access master with enrollment token

Access for small setups via a vouched access master with self-service registration and a single-use enrollment token.

* Good, because the entry hurdle is low for small setups
* Good, because each account is one operator identity with its own Sybil brake
* Good, because keys are pinned at join and the connection follows the rules of peer connections
* Bad, because the access master's evidence is self-declared and secured only via its operator's trust

### Community-level admission by vouching and operator approval

Admission at community level by vouching from an existing participant and approval by the community operator, who assigns the `operator_id`; start with low trust. The docs describe this as the route for sub-masters, and state that small setups without their own membership use an access master instead.

_No pros and cons documented._

### Manual approval of registrations

Registration with manual approval. The docs state that the access master has "no manual approval".

_No pros and cons documented._

### Mandatory confirmation of new keys in the web account

Each new key would need confirmation in the web account. The docs state this as a deliberate decision against: no mandatory confirmation, protection via one-time short-lived token, holder notification and self-service revocation.

_No pros and cons documented._

## More Information

Sources:

* [TECH_STACK.md §2.12, §6.7, §8 no. 32, 34, 38](../en/TECH_STACK.md)
* [ARCHITECTURE.md §7](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs:

* ADR-0004: Hierarchical zones and federated community without central operator
* ADR-0009: Internal CA per master and abstract key store
* ADR-0012: Diversity-based quorum and trust model
* ADR-0013: Data minimization and per-connection send/receive modes
* ADR-0015: Admin authentication and role-based authorization
* ADR-0016: Allowlists, never-block and limits for manual block overrides
