-- Community-Disputes (Haertung): automatische Disputes sind reine Hinweise und werden
-- markiert (`automatic`), damit sie weder pausieren noch im Quorum zaehlen oder Trust
-- kosten. Die UNIQUE-Regel umfasst `automatic`, damit ein Hinweis eines Betreibers einen
-- spaeteren manuellen Dispute desselben Betreibers nicht blockiert. Bestaetigte
-- Decisions, die das manuelle Dispute-Quorum erreichen, werden als `review_needed`
-- markiert statt zurueckgezogen (Entscheidung durch einen Admin).

ALTER TABLE community_decisions ADD COLUMN review_needed INTEGER NOT NULL DEFAULT 0 CHECK (review_needed IN (0, 1));

CREATE TABLE community_events_new (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('dispute', 'confirm')),
    operator_id TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    at          INTEGER NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    weight      REAL NOT NULL,
    penalized   INTEGER NOT NULL DEFAULT 0 CHECK (penalized IN (0, 1)),
    automatic   INTEGER NOT NULL DEFAULT 0 CHECK (automatic IN (0, 1)),
    UNIQUE (decision_id, kind, operator_id, automatic)
) STRICT;

INSERT INTO community_events_new (id, decision_id, kind, operator_id, peer_id, at, reason, weight, penalized, automatic)
    SELECT id, decision_id, kind, operator_id, peer_id, at, reason, weight, penalized, 0 FROM community_events;

DROP TABLE community_events;

ALTER TABLE community_events_new RENAME TO community_events;
