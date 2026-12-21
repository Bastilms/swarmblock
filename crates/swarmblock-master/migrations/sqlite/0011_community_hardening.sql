-- Community hardening (TECH_STACK 5.8): votes per decision (for re-evaluation when
-- a sub-master is removed), covered address units (community limits) and the
-- dispatch log (delivery of the canary/block version per sub-master).

ALTER TABLE community_decisions ADD COLUMN votes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE community_decisions ADD COLUMN covered INTEGER NOT NULL DEFAULT 1 CHECK (covered >= 0);

CREATE TABLE community_deliveries (
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    peer_id     TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('observe', 'block')),
    at          INTEGER NOT NULL,
    PRIMARY KEY (decision_id, peer_id, kind)
) STRICT;
