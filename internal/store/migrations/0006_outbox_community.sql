-- Outgoing federation entries (ADR-0023). Community versions and revocations join the outbox: kind 'community',
-- community_id names the community decision, and the body names the version ("observe", "block" or "revoked"); a
-- revocation entry's decision_id is the wire ID that it revokes. Disputes to an upstream community master
-- (ADR-0022) name their target peer, and so does a community entry queued for one sub-master when it becomes a canary
-- or a downstream sub-master (peer_id). Entries of a decision that a dispute paused are void: they are neither sent nor
-- recorded. The table is rebuilt because the kind list and the zone change (zone is NULL for community entries).
-- The AUTOINCREMENT sequence is carried over: peers keep the last ID they got, and IDs must never go back.
-- community_ack is the last outbox ID up to which the community deliveries of a peer were recorded.
CREATE TABLE outbox_new (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT NOT NULL CHECK (kind IN ('upsert', 'remove', 'dispute', 'community')),
    zone          TEXT REFERENCES zones (zone),
    decision_id   TEXT NOT NULL CHECK (length(decision_id) = 32),
    body          TEXT NOT NULL CHECK (json_valid(body)),
    created_at_ms INTEGER NOT NULL,
    peer_id       TEXT NOT NULL DEFAULT '' CHECK (length(peer_id) <= 64),
    -- No foreign key: a decision is pruned after its entries are no longer needed, and no entry may leave a gap.
    community_id  INTEGER NOT NULL DEFAULT 0,
    void          INTEGER NOT NULL DEFAULT 0 CHECK (void IN (0, 1))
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
-- Community entries of the acknowledgement scan and of a pause.
CREATE INDEX outbox_community ON outbox (id) WHERE kind = 'community' AND void = 0;
CREATE INDEX outbox_community_id ON outbox (community_id) WHERE kind = 'community';

ALTER TABLE peers ADD COLUMN community_ack INTEGER NOT NULL DEFAULT 0;
