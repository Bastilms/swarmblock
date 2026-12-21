-- Access-Portal, Sperren: ein Sperreintrag kann mehrere OIDC-Konten halten. Eine erneute
-- Sperre mit einem anderen OIDC-Hash gibt den alten Hash nicht frei (Entscheidung: das
-- Strengere gewinnt). Bisher konnte `access_bans` nur einen OIDC-Hash je Eintrag speichern.
--
-- 1. Zuordnung Sperreintrag -> OIDC-Hash. `ban_key` ist `access_bans.identity_hash`; beim
--    Entfernen eines Sperreintrags (und bei der Bereinigung abgelaufener Eintraege) gehen
--    die Zuordnungen mit.
CREATE TABLE access_ban_oidc (
    ban_key           BLOB NOT NULL REFERENCES access_bans (identity_hash) ON DELETE CASCADE
                      CHECK (length(ban_key) = 32),
    oidc_identity_hash BLOB NOT NULL CHECK (length(oidc_identity_hash) = 32),
    PRIMARY KEY (ban_key, oidc_identity_hash)
) STRICT;

CREATE INDEX access_ban_oidc_identity ON access_ban_oidc (oidc_identity_hash);

-- 2. Bestehende Zuordnungen uebernehmen.
INSERT INTO access_ban_oidc (ban_key, oidc_identity_hash)
SELECT identity_hash, oidc_identity_hash FROM access_bans WHERE oidc_identity_hash IS NOT NULL;

-- 3. Die alte Spalte entfaellt (ihr Index zuerst).
DROP INDEX access_bans_oidc_identity;
ALTER TABLE access_bans DROP COLUMN oidc_identity_hash;
