-- Outgoing federation changes of shareable decisions, written in the transaction of the decision change
-- (ADR-0023). Entries are pruned by age; the federation reads them by id.

CREATE TABLE outbox (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('upsert', 'remove')),
    zone          TEXT NOT NULL REFERENCES zones (zone),
    decision_id   TEXT NOT NULL CHECK (length(decision_id) = 32),
    body          TEXT NOT NULL CHECK (json_valid(body)),
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX outbox_created ON outbox (created_at_ms);
