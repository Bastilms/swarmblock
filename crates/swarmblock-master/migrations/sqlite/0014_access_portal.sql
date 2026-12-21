-- Access portal (TECH_STACK 2.12, 5.10, 6.7), milestone 7c3b part 1.
--
-- 1. The identity hash becomes an HMAC (BLAKE3 keyed) with a secret key from
--    the key store (security finding F4: an unsalted hash can be reversed to addresses
--    by dictionary attack if the database content is known). The previous hashes
--    (unsalted, from admin creation) can thus never be compared again:
--      * accounts lose the hash and are marked with `identity_hash_legacy = 1`
--        (the masked display remains); they cannot be found for portal login.
--      * block entries (`access_bans`) with the old hash can never match and are
--        removed; blocks must be set again with the new hash (removal with
--        block).
--    The process is recorded in the audit log (numbers only) if anything was affected.
INSERT INTO audit_events (at, actor, action, target, details_json)
SELECT CAST(strftime('%s', 'now') AS INTEGER) * 1000, 'migration',
       'access.identity_hash_migrated', NULL,
       json_object(
           'accounts_cleared',
               (SELECT COUNT(*) FROM access_accounts WHERE login_identity_hash IS NOT NULL),
           'bans_removed', (SELECT COUNT(*) FROM access_bans),
           'note', 'identity hashes are now keyed (HMAC); old hashes cannot match anymore')
WHERE EXISTS (SELECT 1 FROM access_accounts WHERE login_identity_hash IS NOT NULL)
   OR EXISTS (SELECT 1 FROM access_bans);

ALTER TABLE access_accounts ADD COLUMN identity_hash_legacy INTEGER NOT NULL DEFAULT 0
    CHECK (identity_hash_legacy IN (0, 1));
UPDATE access_accounts SET identity_hash_legacy = 1, login_identity_hash = NULL
    WHERE login_identity_hash IS NOT NULL;
DELETE FROM access_bans;

-- 2. Contact address of the holder for notifications (5.10: only data needed for
--    login and notification): encrypted (AES-256-GCM, key from
--    the key store), never in plain text in the database, logs, audit or API.
ALTER TABLE access_accounts ADD COLUMN contact_sealed BLOB;

-- 3. Login links of the portal: only the hash of the token (>= 256 bits), short-lived, single use.
--    `email_hash` is the HMAC of the canonicalized address (per address only the
--    newest link applies); the delivery address is encrypted and disappears with the link.
CREATE TABLE access_portal_links (
    token_hash   BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    email_hash   BLOB NOT NULL CHECK (length(email_hash) = 32),
    email_sealed BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) STRICT;

CREATE INDEX access_portal_links_email ON access_portal_links (email_hash);
CREATE INDEX access_portal_links_expires ON access_portal_links (expires_at);

-- 4. Events of an account (hints in the portal): only kind and actor category, never
--    addresses, tokens or IPs. The newest entries are kept per account.
CREATE TABLE access_portal_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES access_accounts (account_id),
    at         INTEGER NOT NULL,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('owner', 'admin', 'system'))
) STRICT;

CREATE INDEX access_portal_events_account ON access_portal_events (account_id, id);
