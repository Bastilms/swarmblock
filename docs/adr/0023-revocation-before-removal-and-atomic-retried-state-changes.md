# ADR-0023: Revocation before removal; multi-step state changes are atomic and retried

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

An allowlist change can make an existing block decision obsolete, because its address is now protected. `apply_allowlist_change` in `crates/swarmblock-master/src/allowlist_apply.rs` (through `adjust_block_decisions_inner`) handles this.

The first version removed the decision locally before it stored the revocation for the peers. A crash or an error between the two steps left the peers still blocking an allowlisted address, and the master no longer held the decision that would have caused a new revocation. A second problem was in the same function: a cut block (a wide block split around protected addresses) was removed and its parts were written as separate writes. An error in the middle lost parts of the cut block.

The fix is in `allowlist_apply.rs`. The bug was found by a security review of commit `d011c16` (finding G1).

The question is in which order outward effects and local removals happen, and how a failed multi-step change is kept safe.

## Decision Drivers

* Peers must not keep blocking an address that the master has already allowlisted, and the master must be able to repeat the step after a crash
* A multi-step local change is all or nothing
* A failure must be recorded and retried, never lost
* There is no transaction spanning the master and its peers

## Considered Options

* "Revocation first (fail-closed), one store transaction for removal and parts, failures recorded and retried" (chosen)
* "Local removal first, revocation afterwards" (the state before the fix)
* "One distributed transaction across the master and its peers"

## Decision Outcome

Chosen option: "Revocation first (fail-closed), one store transaction for removal and parts, failures recorded and retried", because it makes a repeated run complete the work, and it needs no transaction across independent masters. Concretely:

* **Outward effects first.** `revoke_own_decision` (`crates/swarmblock-master/src/peer/revocation.rs`) stores the revocation before anything local changes. If it fails, the local decision stays in place, the decision is recorded as failed (`decision_failed`, step `revocation`), and the run continues with the next decision.
* **Local change second, in one transaction.** For a cut decision, `replace_decision` (trait `DecisionStore` in `crates/swarmblock-master/src/store/mod.rs`, SQLite implementation in `crates/swarmblock-master/src/store/sqlite.rs`) removes the original and stores its parts in one transaction. Other decisions are removed by `remove_decision`.
* **Failures are recorded and retried.** A failing decision does not stop the run. The failed scope is marked pending (`mark_pending`). `retry_pending_adjustments` in `allowlist_apply.rs` reruns the full pass of that scope with backoff. The backoff grows from 10 minutes up to `RETRY_BACKOFF_MAX_MS` (6 hours, `crates/swarmblock-master/src/state.rs`). A failing retry raises an alarm.
* **Same rule for every multi-step local change:** one store transaction for the local writes, and an outward effect is stored before the local removal.

### Consequences

* Good, because a repeated run after a crash finds the revocation already stored, which is a no-op, and completes the removal
* Good, because a store error no longer loses the parts of a cut block
* Bad, because a block stays in place longer when its revocation cannot be stored
* Bad, because retries add work and more audit entries
* Neutral, because peers apply a stored revocation asynchronously; the master requests forwarding after a new revocation (`request_forward`)

### Confirmation

* Test `failed_adjustment_stays_pending_until_the_retry_job_runs_it` in `crates/swarmblock-master/tests/never_block_adjust.rs`
* Test `failed_retry_alarms_at_the_first_failure_and_then_once_a_day` in `crates/swarmblock-master/tests/never_block_adjust.rs`
* Test `allowlist_adjustment_original_withdrawn_before_the_transaction_stores_no_parts` in `crates/swarmblock-master/tests/federation.rs`
* Review checklist: a function that makes more than one local write must use one store transaction, a failure must be recorded, and an outward effect must be stored before the local removal. A new local multi-step change is rejected in review if it does not meet this.

## Pros and Cons of the Options

### Revocation first (fail-closed), one store transaction for removal and parts, failures recorded and retried

Chosen option as described above.

* Good, because each step can be repeated safely
* Good, because a crash cannot leave the master without the state needed to revoke
* Bad, because a block may stay longer when revocations fail

### Local removal first, revocation afterwards

* Good, because the local state changes immediately
* Bad, because a crash or error between the steps leaves peers blocking an allowlisted address; this is the bug

### One distributed transaction across the master and its peers

* Good, because all sides change together
* Bad, because the peers are independent masters and no such mechanism exists in the federation

## Amendment (2026-12-23)

Amended 2026-12-23 for the community outbox of the Go version (`internal/store/community.go`, `internal/store/outbox.go`, `internal/master/federation_community.go`). The outbox has four kinds: `upsert` and `remove` for shared decisions, `dispute` for one upstream community master, and `community` for the versions and revocations of community decisions. Concretely:

- **Same transaction.** A community version or a revocation is an outbox entry that is written in the same transaction as the state change it reports. A crash leaves both or neither.
- **Delivery by acknowledgement.** A delivery is recorded when the peer acknowledges it: a poll cursor that passes the entry, or a push that the peer accepted. Only entries that the peer may hold at that time are recorded.
- **Pauses.** A dispute pause voids the community entries of the decision that are still in the outbox, so that they cannot count as delivered later. When the pause ends, the due version is queued once.
- **Targeted entries.** A sub-master that becomes a canary or a downstream sub-master later receives the versions it needs, and the revocations of withdrawn decisions that have not expired, as entries for that peer only.
- **Peer row after the entries.** A batch is filtered with the peer row that is read after its outbox entries. A role or canary change commits together with its targeted entries, so an older row could drop them while the cursor moves on.
- **Known limit, accepted.** If a dispute pause starts after a block has reached a sub-master and before that sub-master acknowledged it, and a full resync runs during the pause, the sub-master drops the block until it expires (at most the TTL, default 24 hours).

Tests: `TestRevocationSurvivesRestartBeforeAcknowledgement`, `TestPausedBlockHeldByPeerStaysListedAndIsNotResent`, `TestPausedBlockNotHeldIsSentOnceAfterThePause`, `TestTargetedEntryIsSentOnlyToItsPeer` and `TestPollingLateCanaryGetsObserve` in `internal/master/`.

## More Information

Code references:

* `crates/swarmblock-master/src/allowlist_apply.rs`: `apply_allowlist_change`, `adjust_block_decisions`, `adjust_block_decisions_inner`, `decision_failed`, `mark_pending`, `retry_pending_adjustments`
* `crates/swarmblock-master/src/peer/revocation.rs`: `revoke_own_decision`
* `crates/swarmblock-master/src/store/mod.rs`: `DecisionStore::replace_decision`, `DecisionStore::remove_decision`
* `crates/swarmblock-master/src/store/sqlite.rs`: `replace_decision`
* `crates/swarmblock-master/src/state.rs`: `RETRY_BACKOFF_MAX_MS`

Related ADRs:

* ADR-0007: gRPC data path, REST admin API and signed blocklist distribution
* ADR-0016: Allowlists, never-block and limits for manual block overrides
* ADR-0020: Applied database migrations are immutable
