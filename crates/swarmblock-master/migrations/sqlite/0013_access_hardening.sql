-- Access-Master-Haertung (TECH_STACK 2.12, 5.10, 6.7).
--
-- 1. Eine Login-Identitaet hat hoechstens einen nicht entfernten Account (aktiv oder
--    gesperrt). Entfernte Accounts verlieren ihren Hash (Tombstone) und zaehlen nicht.
CREATE UNIQUE INDEX access_accounts_identity_unique ON access_accounts (login_identity_hash)
    WHERE login_identity_hash IS NOT NULL AND status <> 'removed';

-- 2. Stimmen hinter ausgestellten Access-Decisions (nur Account-ID, Gewicht, Rang), damit
--    eine Decision zurueckgezogen werden kann, wenn ein Account gesperrt oder entfernt
--    wird und das Quorum ohne ihn nicht mehr gilt. Die Zeilen werden geloescht, sobald die
--    Decision nicht mehr aktiv ist (Datenschutz, 5.10).
CREATE TABLE access_decision_votes (
    decision_id   BLOB NOT NULL CHECK (length(decision_id) = 16),
    zone_id       TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    single_source INTEGER NOT NULL CHECK (single_source IN (0, 1)),
    votes_json    TEXT NOT NULL,
    PRIMARY KEY (zone_id, decision_id)
) STRICT;
