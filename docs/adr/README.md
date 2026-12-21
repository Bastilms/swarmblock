# Architecture Decision Records

This directory contains Architecture Decision Records (ADRs) for swarmblock.

## What is an ADR?

An Architectural Decision Record (ADR) captures an important architectural decision made along with its context and consequences. ADRs help teams understand why decisions were made and provide a historical record of architectural evolution.

## ADR Index

| ID | Title | Status | Date |
|----|-------|--------|------|
| [0001](0001-use-madr-for-architecture-decision-records.md) | Use MADR for Architecture Decision Records | accepted | 2026-12-21 |

## Status Legend

| Status | Description |
|--------|-------------|
| proposed | Decision is under consideration |
| accepted | Decision has been approved and is active |
| deprecated | Decision is no longer recommended |
| superseded | Decision has been replaced by another ADR |
| rejected | Decision was considered but not adopted |

## Creating New ADRs

Use the `/adr-new` command to create a new ADR:

```
/adr-new "Title of the decision"
```

## ADR Summary

### ADR-0001: Use MADR for Architecture Decision Records

Architectural decisions in swarmblock are recorded as Markdown ADRs in MADR (full variant) format in docs/adr/, numbered with 4 digits.
