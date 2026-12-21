-- Access portal, OIDC login (TECH_STACK 2.12, 5.10, 6.7), milestone 7c3b part 2.
--
-- 1. Accounts can have an OIDC account bound: the keyed hash (BLAKE3-HMAC with its own
--    key context) of issuer + "\n" + subject. The assignment to the account runs
--    via the canonical e-mail address (`login_identity_hash`); this hash only
--    prevents the same provider account from being bound to several accounts. Per hash at most
--    one non-removed account.
ALTER TABLE access_accounts ADD COLUMN oidc_identity_hash BLOB
    CHECK (oidc_identity_hash IS NULL OR length(oidc_identity_hash) = 32);

CREATE UNIQUE INDEX access_accounts_oidc_identity ON access_accounts (oidc_identity_hash)
    WHERE oidc_identity_hash IS NOT NULL AND status <> 'removed';

-- 2. Block entries: in addition to the hash of the e-mail identity, the OIDC hash, so that a
--    block also applies when the same provider account appears with another address.
--    Existing entries receive NULL (they know no OIDC account).
ALTER TABLE access_bans ADD COLUMN oidc_identity_hash BLOB
    CHECK (oidc_identity_hash IS NULL OR length(oidc_identity_hash) = 32);

CREATE INDEX access_bans_oidc_identity ON access_bans (oidc_identity_hash)
    WHERE oidc_identity_hash IS NOT NULL;
