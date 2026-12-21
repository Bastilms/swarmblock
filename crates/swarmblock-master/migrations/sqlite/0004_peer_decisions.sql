-- Foreign decisions from peers (milestone 7b, TECH_STACK 5.7 "Layering"):
-- kept separate from the local decisions, with origin. `enforced = 1`: adopted
-- as a decision (source = peer) into `decisions` and distributed;
-- `enforced = 0`: only observed (receive_mode = observe), never distributed.
CREATE TABLE peer_decisions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    zone_id            TEXT NOT NULL,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL,
    -- Sender of the triggering contribution (direct peer).
    peer_id            TEXT NOT NULL,
    -- JSON list of all involved peer/origin IDs (for the emergency stop).
    contributors_json  TEXT NOT NULL,
    -- ID of the local decision in `decisions` (only with enforced = 1).
    local_decision_id  BLOB,
    enforced           INTEGER NOT NULL CHECK (enforced IN (0, 1)),
    target             TEXT NOT NULL,
    -- Covered address units (see source limit).
    covered            INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    removed_at         INTEGER,
    removed_reason     TEXT,
    confirmed_at       INTEGER,
    -- Verified decision (origin + chain) for forwarding.
    foreign_decision   BLOB NOT NULL,
    -- Locally stored version (DecisionBody).
    body               BLOB NOT NULL,
    UNIQUE (zone_id, origin_master_id, remote_decision_id)
) STRICT;

CREATE INDEX peer_decisions_peer ON peer_decisions (peer_id, created_at);
CREATE INDEX peer_decisions_active ON peer_decisions (removed_at, expires_at);
CREATE INDEX peer_decisions_local ON peer_decisions (zone_id, local_decision_id);
