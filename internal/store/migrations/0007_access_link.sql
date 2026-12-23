-- Community link of a small master (ADR-0014): its one membership in an access master, joined with a token. The
-- peer row of the community master is the link's peer; deleting that peer row removes the link. At most one row:
-- the CHECK on id allows only the row 1. The TLS key of the link is in the key store, never in this table.
-- Times are Unix milliseconds.
CREATE TABLE community_link (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    peer_id          TEXT NOT NULL UNIQUE REFERENCES peers (master_id) ON DELETE CASCADE,
    access_master_id TEXT NOT NULL CHECK (length(access_master_id) BETWEEN 1 AND 64),
    account_id       TEXT NOT NULL CHECK (length(account_id) BETWEEN 1 AND 64),
    cert             BLOB NOT NULL CHECK (length(cert) BETWEEN 1 AND 65536),
    grace_until_ms   INTEGER NOT NULL,
    joined_at_ms     INTEGER NOT NULL
) STRICT;
