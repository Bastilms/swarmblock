-- Access master hardening (TECH_STACK 2.12, 5.10, 6.7).
--
-- 1. A login identity has at most one non-removed account (active or
--    blocked). Removed accounts lose their hash (tombstone) and do not count.
CREATE UNIQUE INDEX access_accounts_identity_unique ON access_accounts (login_identity_hash)
    WHERE login_identity_hash IS NOT NULL AND status <> 'removed';

-- 2. Votes behind issued access decisions (account ID, weight, rank only), so that
--    a decision can be withdrawn if an account is blocked or removed and the quorum
--    no longer holds without it. The rows are deleted as soon as the
--    decision is no longer active (privacy, 5.10).
CREATE TABLE access_decision_votes (
    decision_id   BLOB NOT NULL CHECK (length(decision_id) = 16),
    zone_id       TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    single_source INTEGER NOT NULL CHECK (single_source IN (0, 1)),
    votes_json    TEXT NOT NULL,
    PRIMARY KEY (zone_id, decision_id)
) STRICT;
