-- Security hardening (review findings F2, F3, F8).
--
-- F2: tombstones of verified revocations. If a revocation arrives before the
-- associated decision, `(origin, decision_id, version)` is kept until
-- `expires_at` and prevents later adoption. `source_peer_id`
-- is the direct sender (limit per sender).
CREATE TABLE revocation_tombstones (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL CHECK (length(remote_decision_id) = 16),
    version            INTEGER NOT NULL,
    source_peer_id     TEXT NOT NULL,
    revoked_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    UNIQUE (origin_master_id, remote_decision_id, version)
) STRICT;

CREATE INDEX revocation_tombstones_source ON revocation_tombstones (source_peer_id, id);
CREATE INDEX revocation_tombstones_expiry ON revocation_tombstones (expires_at);

-- F3: the rollback counter applies only to the same issuer key. Existing
-- rows are bound to the currently pinned key of the peer (own, self-issued
-- directories keep the empty value).
ALTER TABLE key_directories ADD COLUMN issuer_key_id BLOB NOT NULL DEFAULT x'';
UPDATE key_directories
   SET issuer_key_id = COALESCE(
       (SELECT key_id FROM peers WHERE peers.peer_id = key_directories.issuer_master_id), x'');

-- F8: revocation processing looks up peer decisions by (origin, decision_id).
CREATE INDEX peer_decisions_remote ON peer_decisions (origin_master_id, remote_decision_id);
