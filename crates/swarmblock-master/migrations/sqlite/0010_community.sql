-- Community master logic (TECH_STACK 5.8): canary flag per peer, community decisions
-- (canary -> distributed -> withdrawn), counter-evidence (disputes) and late
-- confirmations.

ALTER TABLE peers ADD COLUMN canary INTEGER NOT NULL DEFAULT 0 CHECK (canary IN (0, 1));

CREATE TABLE community_decisions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    -- decision_id of the canary version (action = observe) or of the promoted
    -- version (action = block); both are in the origin body, never the same ID.
    observe_id     BLOB NOT NULL UNIQUE CHECK (length(observe_id) = 16),
    block_id       BLOB NOT NULL UNIQUE CHECK (length(block_id) = 16),
    target         TEXT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('canary', 'distributed', 'withdrawn')),
    created_at     INTEGER NOT NULL,
    canary_until   INTEGER NOT NULL,
    promoted_at    INTEGER,
    expires_at     INTEGER NOT NULL,
    score          REAL NOT NULL,
    confidence     REAL NOT NULL,
    scenarios_json TEXT NOT NULL,
    -- operator_ids of the participating votes (audit/display).
    contributors_json TEXT NOT NULL,
    -- First dispute; distribution paused until paused_until.
    disputed_at    INTEGER,
    paused_until   INTEGER NOT NULL DEFAULT 0,
    -- Late independent confirmation after a dispute.
    confirmed_at   INTEGER,
    withdrawn_at   INTEGER,
    withdrawn_reason TEXT,
    signed_observe BLOB NOT NULL,
    signed_block   BLOB
) STRICT;

CREATE INDEX community_decisions_state ON community_decisions (state, expires_at);

CREATE TABLE community_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('dispute', 'confirm')),
    operator_id TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    at          INTEGER NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    weight      REAL NOT NULL,
    penalized   INTEGER NOT NULL DEFAULT 0 CHECK (penalized IN (0, 1)),
    UNIQUE (decision_id, kind, operator_id)
) STRICT;
