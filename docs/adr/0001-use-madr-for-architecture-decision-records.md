# ADR-0001: Use MADR for Architecture Decision Records

Date: 2026-12-21

## Status

accepted

## Context and Problem Statement

swarmblock is a distributed IP-blocklist system in Rust (master, clients, bouncers, federation, post-quantum TLS). Its architectural decisions so far live only in prose documentation (docs/en/ARCHITECTURE.md, docs/en/TECH_STACK.md). The rationale and the rejected alternatives for individual decisions are not recorded in a traceable, per-decision form. Question: how should architectural decisions be recorded?

## Decision Drivers

* Low overhead: plain Markdown in the repository, reviewable in pull requests
* Captures the considered options with their pros and cons
* Well-known, documented format with tooling support
* Easy to keep consistent across decisions

## Considered Options

* "MADR (Markdown Architectural Decision Records)"
* "Michael Nygard's ADR format"
* "Continue with prose documentation only (ARCHITECTURE.md / TECH_STACK.md)"

## Decision Outcome

Chosen option: "MADR (Markdown Architectural Decision Records)", because it is plain Markdown, explicitly captures considered options with pros/cons and decision drivers, and is a widely used, maintained standard. The full variant is used.

### Consequences

* Good, because decisions and their rationale become traceable per decision
* Good, because options and trade-offs are documented
* Bad, because writing an ADR in the full variant takes more effort than a short note
* Neutral, because the existing prose documents remain and may later be referenced from ADRs

### Confirmation

New architectural decisions are added as numbered files in docs/adr/ and listed in docs/adr/README.md. Compliance is checked during pull request review.

## Pros and Cons of the Options

### MADR (Markdown Architectural Decision Records)

Markdown-based ADR template with sections for decision drivers, considered options, and pros and cons; the full variant adds all of these.

* Good, because it is plain Markdown and lives in the repository next to the code
* Good, because it has explicit sections for decision drivers and considered options
* Good, because it is a widely used, maintained standard
* Bad, because the full variant is more verbose than a short note

### Michael Nygard's ADR format

Lightweight ADR format with the sections Context, Decision, and Consequences.

* Good, because it is very short and quick to write
* Good, because it is widely known
* Neutral, because it has no dedicated section for considered options and their pros and cons
* Bad, because rejected alternatives and their trade-offs are not captured by default

### Continue with prose documentation only (ARCHITECTURE.md / TECH_STACK.md)

Decisions are described within the existing prose documents without a separate per-decision record.

* Good, because no new process or format is needed
* Good, because the existing documents already exist and are maintained
* Neutral, because decisions remain embedded in general descriptions
* Bad, because rationale and rejected alternatives are not traceable per decision

## More Information

The configuration lives in `.claude/adr.local.md`. MADR project: https://adr.github.io/madr/

Status workflow: proposed → accepted → deprecated → superseded (rejected is allowed).
