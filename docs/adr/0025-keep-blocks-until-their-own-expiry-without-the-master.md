# ADR-0025: Keep blocks until their own expiry when the master is unreachable

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

The master signs every blocklist snapshot and delta with a `valid_until` (default 1 hour, ADR-0007). Until now, a client, a remote bouncer or a bouncer agent dropped all blocks of its last valid list once `valid_until` had passed. A restart or reboot of a client also restored those blocks only until `valid_until`.

A master outage longer than one hour therefore removed all protection at once. Such an outage can come from a failure or from an attack on the master. Blocks that are still well inside their own expiry were lost, and the attacker gained the outage as the means to lift them.

The question is what happens to the blocks of the last valid list when no new valid list arrives, both while the process runs and after a restart or reboot.

## Decision Drivers

* An outage of the master or an attack on it must not remove protection that the master has set
* A block must not outlive its own expiry by a wide margin
* A new list is accepted only with a valid signature, version and `valid_until`, as before
* A reboot without the master must not silently enforce blocks that the master had switched to dry run
* The clock after a boot can be wrong until NTP has run

## Considered Options

* "Keep the blocks of the last valid list until each block's own expiry" (chosen)
* "A longer `valid_until`, for example 24 hours, and then the same cut-off as before"
* "Drop the blocks at `valid_until`, as before"

## Decision Outcome

Chosen option: "Keep the blocks of the last valid list until each block's own expiry", because the protection a master has set should end with its own expiry and not with the signature validity of the list. A longer `valid_until` only moves the cut-off, so it would still remove every block at once, and it keeps a signature valid for longer. Concretely:

* **Expired list.** The client enforcer, the remote bouncer and the bouncer agent keep the entries of the last valid list, each until its own `expires_at`. The entries are still filtered by the protected set and by the last known master allowlist. Lists are accepted only with a valid signature, version and `valid_until`, as before.
* **Alarms and status.** While no valid list is in force, the client logs an `ALARM` once on the transition, and the status reports `list_state` = `Expired` and `fallback_active`. The master reports this as `list_expired` and `fallback_active`.
* **Restart of the client.** The blocks restored from the file are used until their own expiry.
* **Reboot without the master.** The client writes the master's dry-run state (global, zone or target) to the same file `blocklist-state.json.entries`, together with the time of the write. The state is written with every write of the entries, and at once when it changes. After a reboot the restored blocks are set without a control frame only if the stored state was not dry run and local dry run is off. Otherwise the fail-safe applies. The fail-safe also applies to a file of the older format, which has no state. New immediate blocks and blocks of a new list stay in the fail-safe dry run until a control frame arrives.
* **Clock.** Expiry is judged on the wall clock. While the clock is behind the time of the last write (no NTP after a boot), the restored blocks are held and nothing is removed from the file. Expired entries stay in the file, so that a corrected clock brings back those that have not expired by then, and no tick deletes them from the file.
* **Lifted blocks.** A block that the master lifted in the meantime disappears when a new valid list arrives.

This changes the rules of ADR-0007 and ADR-0017 at the point of expiry; see their amendments.

### Consequences

* Good, because an outage or an attack on the master no longer removes the protection of the last valid list
* Good, because every block still ends at its own expiry, so no block is kept beyond its expiry by the list validity
* Good, because a restart or reboot keeps the blocks that were in force, unless the master was in dry run when they were stored
* Good, because the status and the alarm show that the list has expired
* Bad, because a block that the master lifted during an outage stays active until the master is reachable again and sends a new valid list. This is the accepted disadvantage of the decision
* Bad, because a dry run that the master switched on while the enforcer was offline cannot be known after a reboot. The restored blocks are then set, as they were stored with dry run off. A dry run that was on when the blocks were stored, with or without a time limit, keeps the fail-safe until a control frame arrives
* Bad, because without NTP and without a hardware clock after a boot, no restored block is enforced until the clock has caught up. In that window the protection is absent, which is the same as before this decision
* Bad, because a file written with a clock that was ahead of the real time holds the restored blocks until that time has come, since nothing rewrites the file while no list is in force
* Bad, because the remote bouncer keeps its list in memory only, as before. After a reboot it serves no list until it reaches the master again. The bouncer agent keeps its own applied entries in its state directory and restores them with the same rule
* Neutral, because the file format changes: `valid_until_ms` is no longer read; the new fields are optional, so older files are still read and keep the fail-safe

### Confirmation

* Client tests in `crates/swarmblock-client/src/enforce/tests.rs`: `expired_list_keeps_blocks_until_their_own_expiry`, `restart_restores_blocks_without_control_when_master_was_not_dry`, `reboot_with_master_dry_run_persisted_sets_nothing_without_control`, `reboot_with_local_dry_run_sets_nothing_without_control`, `reboot_with_older_file_format_keeps_the_fail_safe`, `restored_boot_keeps_new_immediate_blocks_in_fail_safe_dry_run`, `lifted_block_disappears_when_a_new_valid_list_arrives`, `master_dry_run_change_is_persisted_at_once`, `clock_behind_the_last_write_holds_restored_blocks`, `expired_entry_stays_in_the_file_after_a_tick_that_writes_a_change`, `restored_blocks_end_at_their_own_expiry_not_at_valid_until`, `expired_persisted_entries_are_not_restored`
* Core test `expired_valid_until_rejected_and_state_expires` in `crates/swarmblock-core/src/blocklist.rs`
* Remote bouncer test `expired_list_keeps_entries_until_their_own_expiry` in `crates/swarmblock-bouncer/src/engine.rs`
* Bouncer agent tests `expired_list_keeps_entries_until_their_own_expiry` in `crates/swarmblock-bouncer-agent/src/engine.rs` and `the_last_valid_list_keeps_its_entries_until_their_own_expiry`, `persisted_entries_wait_for_a_clock_that_is_not_behind_the_save` in `crates/swarmblock-bouncer-agent/tests/privsep.rs`
* Review checklist: a change to the expiry rule must keep the three cases tested above (expired list, reboot with and without a dry-run state, clock behind the last write), and it must keep the file entries unless a new valid list replaces them

## Pros and Cons of the Options

### Keep the blocks of the last valid list until each block's own expiry

Chosen option as described above.

* Good, because protection set by the master survives an outage and a reboot
* Good, because the expiry of each block remains the single end of its protection
* Bad, because a lifted block stays active during an outage, as described in the consequences

### A longer `valid_until`, then the same cut-off as before

* Good, because the change is one default value and no new code path
* Bad, because the cut-off still removes every block at once, only later
* Bad, because a signature is valid for longer, which widens the window for a stolen list

### Drop the blocks at `valid_until`, as before

* Good, because a lifted block is removed as soon as the list expires
* Bad, because an outage longer than `valid_until` removes all protection at once, which is the failure this ADR records

## More Information

Code references:

* `crates/swarmblock-client/src/enforce/mod.rs`: `EnforcerCore::reconcile` (fallback and clock hold), `load_last_valid` (restore and reboot rule), `store_last_valid` (file with the master dry-run state), `update_dry_run`
* `crates/swarmblock-core/src/blocklist.rs`: `BlocklistReceiver::current_entries`, `desired_blocks`
* `crates/swarmblock-bouncer/src/engine.rs`: `Engine::desired`
* `crates/swarmblock-bouncer-agent/src/engine.rs`: `Engine::desired`
* `crates/swarmblock-bouncer-agent/src/apply.rs`: `EntryStore::load_valid` (clock hold), `ApplyCore::reconcile`

Related ADRs:

* ADR-0007: gRPC data path, REST admin API and signed blocklist distribution (amended at the point of expiry)
* ADR-0010: Linux client with privilege-separated enforcer and remote bouncer
* ADR-0017: Dry-run mode for clients, bouncers, zones and master (amended at the point of expiry and after a reboot)
