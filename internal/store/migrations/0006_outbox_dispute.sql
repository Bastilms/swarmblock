-- Disputes to an upstream community master join the outbox (ADR-0022, ADR-0023): the kind list of 0002 gains
-- 'dispute'. 0002 is applied in existing databases and stays unchanged (ADR-0020), so the table is rebuilt here.
-- The AUTOINCREMENT sequence is carried over: peers keep the last ID they got, and IDs must never go back.
CREATE TABLE outbox_new (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('upsert', 'remove', 'dispute')),
    zone          TEXT NOT NULL REFERENCES zones (zone),
    decision_id   TEXT NOT NULL CHECK (length(decision_id) = 32),
    body          TEXT NOT NULL CHECK (json_valid(body)),
    created_at_ms INTEGER NOT NULL
) STRICT;

INSERT INTO outbox_new (id, kind, zone, decision_id, body, created_at_ms)
    SELECT id, kind, zone, decision_id, body, created_at_ms FROM outbox ORDER BY id;

INSERT INTO sqlite_sequence (name, seq)
    SELECT 'outbox_new', coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'outbox'), 0)
    WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'outbox_new');

UPDATE sqlite_sequence SET seq = max(seq, coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'outbox'), 0))
    WHERE name = 'outbox_new';

DROP TABLE outbox;

ALTER TABLE outbox_new RENAME TO outbox;

CREATE INDEX outbox_created ON outbox (created_at_ms);
