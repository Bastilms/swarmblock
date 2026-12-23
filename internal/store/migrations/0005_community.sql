-- Community master (ADR-0004, ADR-0012, ADR-0016, ADR-0023): community decisions (canary -> distributed ->
-- withdrawn), counter-evidence (disputes) and late confirmations, and the dispatch log of the versions sent to
-- sub-masters. Times are Unix milliseconds; 0 means not set.

CREATE TABLE community_decisions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Wire IDs of the canary version (observe) and of the promoted version (block); never equal.
    observe_id       BLOB NOT NULL UNIQUE CHECK (length(observe_id) = 16),
    block_id         BLOB NOT NULL UNIQUE CHECK (length(block_id) = 16),
    target           TEXT NOT NULL,
    -- Start address of target as 16 bytes (IPv4 mapped), for the range lookup of overlapping targets.
    net_start        BLOB NOT NULL CHECK (length(net_start) = 16),
    state            TEXT NOT NULL CHECK (state IN ('canary', 'distributed', 'withdrawn')),
    created_at_ms    INTEGER NOT NULL,
    canary_until_ms  INTEGER NOT NULL,
    promoted_at_ms   INTEGER NOT NULL DEFAULT 0,
    expires_at_ms    INTEGER NOT NULL,
    score            REAL NOT NULL,
    confidence       REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    scenarios        TEXT NOT NULL CHECK (json_valid(scenarios)),
    -- operator_ids of the counting votes, and the votes themselves (JSON of CommunityVote, with identity keys).
    voters           TEXT NOT NULL CHECK (json_valid(voters)),
    votes            TEXT NOT NULL CHECK (json_valid(votes)),
    covered          INTEGER NOT NULL CHECK (covered >= 0),
    -- First manual dispute; promotion and sending are paused until paused_until_ms.
    disputed_at_ms   INTEGER NOT NULL DEFAULT 0,
    paused_until_ms  INTEGER NOT NULL DEFAULT 0,
    -- The due version was queued again after the current pause ended (see ResumeCommunityPauses).
    resume_queued    INTEGER NOT NULL DEFAULT 0 CHECK (resume_queued IN (0, 1)),
    confirmed_at_ms  INTEGER NOT NULL DEFAULT 0,
    review_needed    INTEGER NOT NULL DEFAULT 0 CHECK (review_needed IN (0, 1)),
    withdrawn_at_ms  INTEGER NOT NULL DEFAULT 0,
    withdrawn_reason TEXT NOT NULL DEFAULT '',
    -- The signed versions are read only by CommunitySignedVersion; lists never load them.
    signed_observe   TEXT NOT NULL CHECK (json_valid(signed_observe)),
    -- Empty until promotion.
    signed_block     TEXT NOT NULL DEFAULT '' CHECK (signed_block = '' OR json_valid(signed_block)),
    -- Signed revocations of the withdrawn versions (JSON array), stored with the withdrawal until they expire.
    signed_revocations TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(signed_revocations))
) STRICT;

CREATE INDEX community_decisions_state ON community_decisions (state, expires_at_ms);
CREATE INDEX community_decisions_created ON community_decisions (created_at_ms);
CREATE INDEX community_decisions_net ON community_decisions (net_start);

CREATE TABLE community_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('dispute', 'confirm')),
    operator_id TEXT NOT NULL,
    peer_id     TEXT NOT NULL,
    at_ms       INTEGER NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    weight      REAL NOT NULL CHECK (weight >= 0),
    penalized   INTEGER NOT NULL DEFAULT 0 CHECK (penalized IN (0, 1)),
    -- Automatic disputes are hints: they neither pause nor count toward the quorum nor cost trust.
    automatic   INTEGER NOT NULL DEFAULT 0 CHECK (automatic IN (0, 1)),
    -- Identity keys of the event (origin and sender); events that share a key count as one.
    keys        TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(keys)),
    UNIQUE (decision_id, kind, operator_id, automatic)
) STRICT;

-- The version of a decision that a sub-master has demonstrably received: recorded when the sub-master acknowledges
-- its outbox (RecordCommunityAck). Revocations are not recorded: they go to every sub-master until they expire.
CREATE TABLE community_deliveries (
    decision_id INTEGER NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    peer_id     TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('observe', 'block')),
    at_ms       INTEGER NOT NULL,
    PRIMARY KEY (decision_id, peer_id, kind)
) STRICT;
