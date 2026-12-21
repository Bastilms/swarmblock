-- Access portal, blocks: a block entry can hold several OIDC accounts. A renewed
-- block with another OIDC hash does not release the old hash (decision: the
-- stricter one wins). Previously `access_bans` could store only one OIDC hash per entry.
--
-- 1. Assignment block entry -> OIDC hash. `ban_key` is `access_bans.identity_hash`; when
--    a block entry is removed (and when expired entries are cleaned up), the
--    assignments go with it.
CREATE TABLE access_ban_oidc (
    ban_key           BLOB NOT NULL REFERENCES access_bans (identity_hash) ON DELETE CASCADE
                      CHECK (length(ban_key) = 32),
    oidc_identity_hash BLOB NOT NULL CHECK (length(oidc_identity_hash) = 32),
    PRIMARY KEY (ban_key, oidc_identity_hash)
) STRICT;

CREATE INDEX access_ban_oidc_identity ON access_ban_oidc (oidc_identity_hash);

-- 2. Take over existing assignments.
INSERT INTO access_ban_oidc (ban_key, oidc_identity_hash)
SELECT identity_hash, oidc_identity_hash FROM access_bans WHERE oidc_identity_hash IS NOT NULL;

-- 3. The old column is dropped (its index first).
DROP INDEX access_bans_oidc_identity;
ALTER TABLE access_bans DROP COLUMN oidc_identity_hash;
