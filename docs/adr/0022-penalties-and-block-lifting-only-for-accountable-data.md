# ADR-0022: Penalties and block lifting only for data the actor is accountable for

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

Two bugs, both found in security review, showed the same mistake: a peer or client was held responsible, or was given power over blocks, for data it could not verify or control.

1. **Abuse counter for relayed bodies.** A peer that sends invalid messages is counted and disconnected after a threshold (`count_invalid` and `enforce_abuse` in `crates/swarmblock-master/src/peer/abuse.rs`). The counter also counted faults that the sending peer could not see: a decision relayed from another origin that failed the time tolerance or the hop limit. Later, a peer could avoid the counter by naming a made-up origin: an unknown key gave an uncounted label. The current code keeps that uncounted label for unknown keys, because a master may simply not know the key of a legitimate origin. Labels are decided in `crates/swarmblock-master/src/peer/federation.rs` (`origin_body_label`, `provenance_label`, `unverified_body_label`), and the counted reasons are decided by `is_invalid_reason` in `abuse.rs`.

2. **Retroactive never-block lifted blocks on address change.** Retroactive never-block first let a client's source address change lift existing blocks. A compromised client key that connected from changing addresses could therefore free arbitrary addresses. `check_address_change` in `crates/swarmblock-master/src/state.rs` now only raises an alarm for a changed address.

The question is which data may penalize a peer or change existing blocks.

## Decision Drivers

* A peer or client must be penalized only for faults it is verifiably responsible for
* A compromised key must not be able to free addresses or change blocks by itself
* Operator decisions must stay authorized and audited
* Bounded, honest faults (for example a clock skew on a relay) must not disconnect healthy peers

## Considered Options

* "Penalize and lift only on verifiable own faults and on operator-verified or authenticated data" (chosen)
* "Penalize every invalid message and protect automatically on address change" (the state before the fixes)
* "Ignore all invalid messages without penalty"

## Decision Outcome

Chosen option: "Penalize and lift only on verifiable own faults and on operator-verified or authenticated data", because it ties each consequence to the actor's own signature, origin or message format. Concretely:

* **Penalties.** A peer is counted only for reasons it is responsible for: `bad_signature`, `key_mismatch`, `malformed`, `too_large` and `too_many_entries` (`is_invalid_reason` in `abuse.rs`). Time reasons (`not_yet_valid`, `expired`) and the hop limit (`hop_limit`) are not counted. A failure in a relayed body is labelled `relayed_invalid` and not counted when the provenance chain verifies to the sender (`origin_body_label`, `unverified_body_label` in `federation.rs`).
* **Client address changes.** A changed source address never changes existing blocks by itself. It raises an alarm and protects only blocks created at the new address until an operator confirms it (`confirm_client_address` in `crates/swarmblock-master/src/admin.rs`, API handler in `crates/swarmblock-master/src/api/handlers.rs`). The confirmation carries the address the operator reviewed. If the current address differs, the request is refused with HTTP 409 and nothing changes.
* **Lifting blocks.** Existing blocks are cut or withdrawn only on data an operator has verified, or on authenticated configuration (the allowlists and never-block sets of ADR-0016). Client-controlled or unverified input never does this.

Addendum of 2026-12-22, from a security review of the Go federation (`internal/master/federation*.go`):

* **Peer host names.** The addresses a peer's host name resolves to are controlled by the peer. They adjust existing blocks only for the first confirmed resolution within one hour after an administrator set the endpoint; that set is stored with the peer. Later addresses, and a resolution after that hour, protect new blocks only and raise `peer_address_changed`. Setting the endpoint again confirms the current addresses. An answer with more than 16 addresses is ignored.
* **Trust gain.** A peer knows our blocks, because we send them. A decision that repeats one of our blocks therefore confirms nothing. Trust grows only when a later own block overlaps a decision that was adopted from the peer before, once per decision.
* **Revocations.** A revocation acts only on decisions of the origin that signed it. Tombstones are keyed by decision ID and origin, so one master cannot suppress the decision or the revocation of another.
* **Disabled or removed peers.** Votes delivered or signed by a peer that is disabled, removed or no longer applied do not count.
* **Times from peers** are bounded before they are added or subtracted; an overflow must not pass a limit.

### Consequences

* Good, because a compromised key cannot free addresses by changing its source address
* Good, because a peer is not disconnected for faults it cannot see
* Bad, because a legitimately moved client stays unprotected at its new address until an operator confirms it
* Bad, because a made-up origin with an unknown key is not counted in itself; the risk is bounded only by the per-peer message and verify budgets, and this residual risk remains known
* Neutral, because `is_invalid_reason` must follow this rule whenever a new reason string is added

### Confirmation

* Test `only_own_invalid_bodies_and_origin_faults_count_as_invalid` in `crates/swarmblock-master/tests/federation.rs`
* Test `made_up_origin_with_unknown_key_is_not_counted_while_known_bad_chains_are` in `crates/swarmblock-master/tests/federation.rs`
* Tests in `crates/swarmblock-master/tests/never_block_adjust.rs`: `client_ip_change_keeps_existing_block_and_raises_one_alarm` and `confirmation_refuses_a_stale_address_and_changes_nothing`
* Review checklist: every new reason string passed to `count_invalid`, and every new path that removes or cuts a block, is checked: the fault must be verifiable by the actor, and the block change must rest on operator-verified or authenticated data.

## Pros and Cons of the Options

### Penalize and lift only on verifiable own faults and on operator-verified or authenticated data

Chosen option as described above.

* Good, because each penalty matches the actor's own signature, origin or format
* Good, because a key alone cannot change existing blocks
* Bad, because the rule needs a careful label for every new failure reason
* Bad, because operators must confirm legitimate address changes

### Penalize every invalid message and protect automatically on address change

* Good, because no extra label logic and no operator action for address changes
* Bad, because honest relays are disconnected for faults they cannot see; this is the first bug
* Bad, because a compromised key can free arbitrary addresses by changing its source address; this is the second bug

### Ignore all invalid messages without penalty

* Good, because no honest peer is ever disconnected by mistake
* Bad, because a peer could send invalid messages without limit, and the per-peer budgets would be the only protection

## Amendment (2026-12-23)

Amended 2026-12-23 for the community consensus of the Go version (`internal/community/`, `internal/master/federation_community.go`). The rule stays: a single operator, a single vote or a relay alone decides nothing. Concretely:

- **Quorum per scenario.** A scenario is confirmed when at least `k` independent operators list it and their weights reach `t`. Votes for other scenarios neither help nor disturb this quorum. If the votes reach `k` and `t` in total but no scenario is confirmed, the outcome is `scenario_disagreement` and no decision is made.
- **Median.** The score and the lifetime of a community decision are the median of the independent operators; with two operators, the lower value. Votes whose remaining life is not longer than the canary period do not count, and a report with such a remaining life is refused (`expired`).
- **Defaults that fit together (2026-12-25).** The canary period is 15 minutes by default (was 1 hour) and the decision of an access master lives 4 hours (was 1 hour). With one hour each, the community master refused every first block of a default zone and every decision of an access master as expired. The canary period must stay below the shortest block of the participants. An access master renews its vote after one window while the attack goes on, because the community counts a vote for one window only. Trade-off: less time to stop a wrong block before the release to all. No program sends manual disputes yet, so the brake is the withdrawal by an admin of the community master, before or after the release. Tests with default values only: `TestCommunityDefaultsAcceptFirstBlocks`, `TestCommunityDefaultsAcceptAccessDecisions`, `TestCommunityDefaultsAccessVoteIsRenewed`.
- **Limits.** An operator at its own hourly limit is left out for that target only. Global limits keep the candidates.
- **Relays.** A relayed vote cannot replace a direct vote of the same operator, and it costs the relay no trust. A wider report does not confirm a narrower decision.

Tests: `TestQuorumNeedsThreeIndependentOperatorsAndDuplicatesCountOnce`, `TestUnrelatedScenarioDoesNotSabotageTheDecision`, `TestDecisionTakesMedianScoreAndScenarioIntersection`, `TestReportWithoutCanaryLifetimeIsRefused`, `TestOperatorAtLimitIsRemovedFromVerdictNotTheTarget`, `TestRelayedVoteIsNotPenalizedWhenDecisionIsWithdrawn` and `TestWiderReportDoesNotConfirmNorDuplicateADecision` in `internal/community/community_test.go`.

## More Information

Code references:

* `crates/swarmblock-master/src/peer/abuse.rs`: `is_invalid_reason`, `count_invalid`, `enforce_abuse`
* `crates/swarmblock-master/src/peer/federation.rs`: `origin_body_label`, `provenance_label`, `unverified_body_label`
* `crates/swarmblock-master/src/state.rs`: `check_address_change`
* `crates/swarmblock-master/src/admin.rs`: `confirm_client_address`
* `crates/swarmblock-master/src/api/handlers.rs`: `confirm_client_address` (REST handler)

Related ADRs:

* ADR-0012: Diversity-based quorum and trust model
* ADR-0015: Admin authentication and role-based authorization (the confirmation is an authorized admin action)
* ADR-0016: Allowlists, never-block and limits for manual block overrides
* ADR-0021: Size and count limits apply before decoding and before expensive work
