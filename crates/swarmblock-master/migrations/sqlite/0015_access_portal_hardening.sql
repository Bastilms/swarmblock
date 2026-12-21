-- Access portal, hardening (findings P-01, P-10).
--
-- 1. Sealed portal data (contact addresses, addresses in login links) is from now on
--    sealed with its own sub-key derived from the root key and its own AAD prefix
--    (no longer with the root key and the context of the TOTP secrets). The portal is new
--    and has no production data yet; instead of re-encrypting existing data at start,
--    the values sealed under the old key are discarded here:
--      * contact addresses are recorded again at the holder's next login (until then only
--        the notification e-mails are missing; the hints in the portal remain);
--      * open login links become invalid (simply repeat the request).
--    The process is recorded in the audit log (numbers only) if anything was affected.
INSERT INTO audit_events (at, actor, action, target, details_json)
SELECT CAST(strftime('%s', 'now') AS INTEGER) * 1000, 'migration',
       'access.portal_seal_key_migrated', NULL,
       json_object(
           'contacts_cleared',
               (SELECT COUNT(*) FROM access_accounts WHERE contact_sealed IS NOT NULL),
           'links_removed', (SELECT COUNT(*) FROM access_portal_links),
           'note', 'portal data is now sealed with a dedicated derived key; old values were dropped')
WHERE EXISTS (SELECT 1 FROM access_accounts WHERE contact_sealed IS NOT NULL)
   OR EXISTS (SELECT 1 FROM access_portal_links);

UPDATE access_accounts SET contact_sealed = NULL WHERE contact_sealed IS NOT NULL;
DELETE FROM access_portal_links;

-- 2. Waiting time after a self-deletion (`[access.portal] reregister_cooldown`): not a
--    block entry, but its own time-limited entry with the identity HMAC.
--    It is deleted after expiry (TECH_STACK 5.10) and contains nothing but
--    the hash and two times.
CREATE TABLE access_reregister_cooldowns (
    identity_hash BLOB PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at    INTEGER NOT NULL,
    until_at      INTEGER NOT NULL
) STRICT;

CREATE INDEX access_reregister_cooldowns_until ON access_reregister_cooldowns (until_at);
