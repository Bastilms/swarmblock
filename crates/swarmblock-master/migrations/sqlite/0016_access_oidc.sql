-- Access-Portal, OIDC-Login (TECH_STACK 2.12, 5.10, 6.7), Meilenstein 7c3b Teil 2.
--
-- 1. Konten koennen ein OIDC-Konto gebunden haben: der keyed Hash (BLAKE3-HMAC mit eigenem
--    Schluessel-Kontext) von Aussteller + "\n" + Subject. Die Zuordnung zum Konto laeuft
--    ueber die kanonische E-Mail-Adresse (`login_identity_hash`); dieser Hash verhindert
--    nur, dass dasselbe Anbieter-Konto an mehrere Accounts gebunden wird. Je Hash hoechstens
--    ein nicht entfernter Account.
ALTER TABLE access_accounts ADD COLUMN oidc_identity_hash BLOB
    CHECK (oidc_identity_hash IS NULL OR length(oidc_identity_hash) = 32);

CREATE UNIQUE INDEX access_accounts_oidc_identity ON access_accounts (oidc_identity_hash)
    WHERE oidc_identity_hash IS NOT NULL AND status <> 'removed';

-- 2. Sperreintraege: zusaetzlich zum Hash der E-Mail-Identitaet der OIDC-Hash, damit eine
--    Sperre auch dann greift, wenn dasselbe Anbieter-Konto mit einer anderen Adresse
--    auftaucht. Bestehende Eintraege bekommen NULL (sie kennen kein OIDC-Konto).
ALTER TABLE access_bans ADD COLUMN oidc_identity_hash BLOB
    CHECK (oidc_identity_hash IS NULL OR length(oidc_identity_hash) = 32);

CREATE INDEX access_bans_oidc_identity ON access_bans (oidc_identity_hash)
    WHERE oidc_identity_hash IS NOT NULL;
