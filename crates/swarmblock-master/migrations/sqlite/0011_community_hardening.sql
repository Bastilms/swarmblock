-- Community-Haertung (TECH_STACK 5.8): Stimmen je Decision (fuer die Neubewertung beim
-- Entfernen eines Sub-Masters), abgedeckte Adress-Einheiten (Community-Limits) und das
-- Versandprotokoll (Zustellung der Canary-/Block-Fassung je Sub-Master).

ALTER TABLE community_decisions ADD COLUMN votes_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE community_decisions ADD COLUMN covered INTEGER NOT NULL DEFAULT 1 CHECK (covered >= 0);

CREATE TABLE community_deliveries (
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    peer_id     TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('observe', 'block')),
    at          INTEGER NOT NULL,
    PRIMARY KEY (decision_id, peer_id, kind)
) STRICT;
