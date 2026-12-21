-- Milestone 7c1: revocations of decisions to peers and key directory.
--
-- Revocations: origin-signed revocations (`Signed`, context
-- CTX_DECISION_REVOCATION), own (origin = this master ID, `received_from`
-- NULL) and those received for passing on. They are kept until `expires_at` (expiry of the
-- withdrawn decision) and sent again per session.
CREATE TABLE peer_revocations (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL CHECK (length(remote_decision_id) = 16),
    version            INTEGER NOT NULL,
    -- Sender from whom the revocation came (NULL: own revocation).
    received_from      TEXT,
    revoked_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    -- Encoded `Signed` (to be passed on unchanged).
    signed             BLOB NOT NULL,
    -- Encoded DecisionBody (local only; filter of the forwarding policy).
    body               BLOB NOT NULL,
    -- JSON list of peer IDs that must never receive the revocation (chain of the
    -- forwarded decision).
    exclude_json       TEXT NOT NULL DEFAULT '[]',
    UNIQUE (origin_master_id, remote_decision_id, version)
) STRICT;

CREATE INDEX peer_revocations_expiry ON peer_revocations (expires_at);

-- Most recently accepted key directory per issuer (rollback protection and
-- restart). For the own community master: the most recently issued one.
CREATE TABLE key_directories (
    issuer_master_id TEXT PRIMARY KEY,
    version          INTEGER NOT NULL,
    valid_until      INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    -- Encoded `Signed` (payload = KeyDirectory).
    signed           BLOB NOT NULL
) STRICT;
