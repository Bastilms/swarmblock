-- Community disputes (hardening): automatic disputes are pure hints and are marked
-- (`automatic`), so that they neither pause nor count toward the quorum nor cost trust. The UNIQUE
-- rule includes `automatic`, so that a hint from an operator does not block a later
-- manual dispute of the same operator. Confirmed decisions that reach the manual
-- dispute quorum are marked as `review_needed` instead of withdrawn
-- (decision by an admin).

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

-- Before this migration the automatic disputes were recognized only by their reason text
-- (`auto_dispute` reasons); those rows are marked automatic, every other row is manual.
INSERT INTO community_events_new (id, decision_id, kind, operator_id, peer_id, at, reason, weight, penalized, automatic)
    SELECT id, decision_id, kind, operator_id, peer_id, at, reason, weight, penalized,
        CASE WHEN kind = 'dispute' AND reason IN ('local_allow', 'own_client', 'allowlisted') THEN 1 ELSE 0 END
    FROM community_events;

DROP TABLE community_events;

ALTER TABLE community_events_new RENAME TO community_events;
