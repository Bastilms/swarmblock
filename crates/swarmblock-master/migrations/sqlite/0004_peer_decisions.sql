-- Fremde Decisions von Peers (Meilenstein 7b, TECH_STACK 5.7 "Mehrstufigkeit"):
-- getrennt von den lokalen Decisions, mit Herkunft. `enforced = 1`: als
-- Decision (source = peer) in `decisions` uebernommen und verteilt;
-- `enforced = 0`: nur beobachtet (receive_mode = observe), nie verteilt.
CREATE TABLE peer_decisions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    zone_id            TEXT NOT NULL,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL,
    -- Absender des ausloesenden Beitrags (direkter Peer).
    peer_id            TEXT NOT NULL,
    -- JSON-Liste aller beteiligten Peer-/Origin-IDs (fuer den Not-Aus).
    contributors_json  TEXT NOT NULL,
    -- ID der lokalen Decision in `decisions` (nur bei enforced = 1).
    local_decision_id  BLOB,
    enforced           INTEGER NOT NULL CHECK (enforced IN (0, 1)),
    target             TEXT NOT NULL,
    -- Abgedeckte Adress-Einheiten (siehe Quellen-Limit).
    covered            INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    removed_at         INTEGER,
    removed_reason     TEXT,
    confirmed_at       INTEGER,
    -- Verifizierte Decision (Origin + Kette) fuer die Weiterleitung.
    foreign_decision   BLOB NOT NULL,
    -- Lokal gespeicherte Fassung (DecisionBody).
    body               BLOB NOT NULL,
    UNIQUE (zone_id, origin_master_id, remote_decision_id)
) STRICT;

CREATE INDEX peer_decisions_peer ON peer_decisions (peer_id, created_at);
CREATE INDEX peer_decisions_active ON peer_decisions (removed_at, expires_at);
CREATE INDEX peer_decisions_local ON peer_decisions (zone_id, local_decision_id);
