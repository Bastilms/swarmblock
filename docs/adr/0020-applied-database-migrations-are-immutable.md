# ADR-0020: Applied database migrations are immutable

Date: 2026-12-22

## Status

accepted

## Context and Problem Statement

The master keeps its SQLite schema in `crates/swarmblock-master/migrations/sqlite/`, and the client keeps its schema in `crates/swarmblock-client/migrations/`. Both are applied at start-up by `sqlx::migrate!`. sqlx stores a checksum of every migration file in the database when it applies the file, and compares the checksum again on every later start. Any byte change to an applied file therefore changes its checksum, even if only a comment changes.

Before the first release, the comments of all SQL migrations were translated to English, and migration `0019_community_review.sql` was also changed in content. A database that had already applied `0019` would no longer start, because its stored checksum no longer matched the file. A security review found this before the first release, so the change was accepted once. Nothing in the repository stopped it, so the same mistake could happen again.

The question is which rule applies to migration files once the software is released.

## Decision Drivers

* An upgrade must never stop an existing database from starting
* The schema history must stay traceable, one version number per change
* The rule must be checkable mechanically, not only by memory
* Comment-only changes are not exempt, because sqlx checksums the whole file

## Considered Options

* "Applied migrations are immutable from v0.1.0 on; every change is a new migration" (chosen)
* "Migrations may be edited freely until the schema is final"
* "Immutability enforced by review convention only, without tooling"

## Decision Outcome

Chosen option: "Applied migrations are immutable from v0.1.0 on; every change is a new migration", because it is the only option that keeps existing databases starting after an upgrade, and it is simple enough to check mechanically. Concretely:

* From the first release (v0.1.0) on, a migration file that has been released, or applied in any environment, is never edited. This includes its comments, whitespace and line endings.
* Every schema change, and every correction to an applied migration, is a new migration file with the next version number in the same directory.
* The rule covers both directories: `crates/swarmblock-master/migrations/sqlite/` and `crates/swarmblock-client/migrations/`.

### Consequences

* Good, because an upgrade cannot break an existing database through a checksum mismatch
* Good, because the schema history stays readable as a sequence of versioned changes
* Bad, because a typo or a wrong comment in a released migration is corrected by a new migration, not by an edit
* Bad, because before v0.1.0 the rule does not apply yet, so a development database that applied a migration which is later edited must be recreated
* Neutral, because the numbering in `sqlite/` has no file `0018`; the rule does not change that numbering

### Confirmation

* Planned: a CI check that compares the migration files of every released tag with the working tree and fails if a released file has changed. The check is not implemented yet; until it exists, the review checklist is the only check.
* Review checklist: every pull request that touches a file under a `migrations/` directory is checked against this ADR. A change to a file that exists in a released tag is rejected, and the correction is asked for as a new migration.

## Pros and Cons of the Options

### Applied migrations are immutable from v0.1.0 on; every change is a new migration

Chosen option as described above.

* Good, because existing databases start after every upgrade
* Good, because one simple rule can be checked in CI and in review
* Bad, because small corrections need a new migration file

### Migrations may be edited freely until the schema is final

* Good, because no extra migration files are needed for corrections during development
* Bad, because an edit to an applied migration breaks every database that applied it, which is the failure this ADR records
* Bad, because the rule for "final" is vague and has no mechanical check

### Immutability enforced by review convention only, without tooling

* Good, because no CI work is needed
* Bad, because the rule depends on every reviewer knowing it; the translation change was caught only by a security review, not by a check
* Bad, because a comment-only change looks harmless and is easy to approve

## More Information

Code references:

* `crates/swarmblock-master/migrations/sqlite/` (`0001_init.sql` to `0019_community_review.sql`)
* `crates/swarmblock-client/migrations/` (`0001_init.sql`, `0002_outbox_batch_id.sql`)
* `crates/swarmblock-master/src/store/sqlite.rs`: `sqlx::migrate!("./migrations/sqlite")`
* `crates/swarmblock-client/src/state.rs`: `sqlx::migrate!("./migrations")`

Related ADRs:

* ADR-0005: One master binary with small and large mode behind storage traits
* ADR-0019: Deployment artifacts, packaging and CI (the planned check belongs to the CI pipeline)

## Amendment (2026-12-22, Go rewrite)

The Go version starts with a new database (see [ADR-0026](0026-rewrite-in-go-as-a-fresh-start.md)). For its migrations the rule counts from the first Go release on.
