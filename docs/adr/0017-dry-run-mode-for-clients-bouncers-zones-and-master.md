# ADR-0017: Dry-run mode for clients, bouncers, zones and master

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

swarmblock is introduced into existing environments, where enforcement that starts live could cause operational risk. The question is how a read-only mode is switched on and off per client, bouncer, zone and master, so that a dry run cannot silently turn into live enforcement.

## Decision Drivers

* Introduction without operational risk
* Problems must be detected early during introduction
* A client or bouncer must not run live despite a master or zone dry run
* An unexpected silent switch-off of enforcement must be noticed, even during a long-running dry run
* No uncontrolled switch to live enforcement if the master fails

## Considered Options

* "Read-only dry_run switch with OR combination of four sources and signed control frames" (chosen)

_No alternatives are documented in the source documents._

## Decision Outcome

Chosen option: "Read-only dry_run switch with OR combination of four sources and signed control frames", because it allows introduction without operational risk, prevents a client or bouncer from running live despite a master or zone dry run, and fails safe when no valid control state has been received. Concretely:

* **Switches:** `dry_run: bool` per client or bouncer, per zone and per master. The master switch applies to all zones, clients and bouncers of the master.
* **Effective state:** logical OR of the local switch (`dry_run` in `enforcer.toml` or `bouncer.toml`), the master switch, the zone switch and the client or bouncer switch.
* **Control frames:** master, zone and target switches travel as hybrid-signed control frames (version, `valid_until`, optionally `until` per switch). Switching on the master is restricted to `admin`; the zone switch is restricted to `admin` of the zone or master-wide.
* **Fail-safe:** as long as no valid control frame has ever been accepted, dry run applies (`AwaitingControl`).
* **During dry run:** evaluation, signals, decisions, distribution and all checks continue. The enforcer sets no new blocks, including no local immediate blocks. Removals continue, and existing entries expire via TTL.
* **Expiry:** when `valid_until` expires, the last valid state remains in effect. An optional time limit (`dry_run_max_secs` on the enforcer) can end dry run.
* **Leaving dry run:** the validly signed snapshot is applied as initial reconciliation. Local immediate blocks from the dry-run period are not made up for.
* **Remote bouncers:** in dry run, no new block entries are delivered via the pull endpoint.
* **Bouncer agents:** an agent follows the control frame of its bouncer: the bouncer serves the last valid frame of the master unchanged, and the agent verifies it itself and accepts only frames made for its bouncer.

### Consequences

* Good, because dry run blocks nothing new, and "would block" and "would be rejected" are shown as log, metric and web panel statistics
* Good, because a client starts blocking nothing until the master has communicated its state in signed form
* Good, because the four OR-combined sources prevent a client or bouncer from running live despite a master or zone dry run
* Good, because the dry-run status is permanently visible per client, bouncer, zone and master
* Good, because every switch into dry run triggers an alarm, which repeats periodically while the dry run is active, and an audit entry
* Good, because signals and decisions from dry-run setups are forwarded to peers and the community normally and count in full
* Bad, because plain file or HTTP providers (for example nginx or Traefik) cannot check the signature and do not evaluate the dry-run state delivered with the list; the target then trusts the remote bouncer, which enforces dry run itself (limitation)
* Neutral, because when `valid_until` expires while the master is unreachable, the client or bouncer remains in dry run and raises an alarm

### Confirmation

Dry-run status (`dry_run`, effective state, source) is shown permanently in the CLI, REST API, web panel and metrics. Each switch into dry run raises an alarm and an audit entry (TECH_STACK.md §2.7, §5.9; ARCHITECTURE.md §6.5). The "would block" counter per client, bouncer, zone and master provides a further check (TECH_STACK.md §2.7).

## Pros and Cons of the Options

### Read-only dry_run switch with OR combination of four sources and signed control frames

Chosen option as described above.

* Good, because introduction carries no operational risk
* Good, because the fail-safe blocks nothing before a valid signed state has been received
* Good, because silent switch-off of enforcement is noticed through repeated alarms
* Bad, because plain file or HTTP providers do not evaluate the dry-run state, so the target must trust the remote bouncer

## Amendment (2026-12-22)

Amended 2026-12-22: at the point of expiry, the blocks of the last valid list keep their own expiry instead of ending with the list's `valid_until` (ADR-0025). After a reboot without a control frame, the blocks restored from the file are set if the master was not in dry run when they were stored and local dry run is off; otherwise, and for all new blocks, the fail-safe dry run applies until control arrives. The master's dry-run state is therefore stored with the entries and written when it changes. A dry run that the master switched on while the enforcer was offline is not known after a reboot.

## More Information

Sources:

* [TECH_STACK.md §8 no. 33, 39–44](../en/TECH_STACK.md)
* [ARCHITECTURE.md §6.5](../en/ARCHITECTURE.md)

Decision table as of 2026-12-18 (TECH_STACK.md §8).

Related ADRs:

* ADR-0010: Linux client with privilege-separated enforcer and remote bouncer
* ADR-0014: Access master with self-service enrollment for small setups
* ADR-0015: Admin authentication and role-based authorization
* ADR-0016: Allowlists, never-block and limits for manual block overrides
* ADR-0018: Observability and optional web panel
