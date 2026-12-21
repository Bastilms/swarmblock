-- Access-Portal (TECH_STACK 2.12, 5.10, 6.7), Meilenstein 7c3b Teil 1.
--
-- 1. Der Identitaets-Hash wird ein HMAC (BLAKE3 keyed) mit einem geheimen Schluessel aus
--    dem Keystore (Sicherheitsbefund F4: ein ungesalzener Hash laesst sich bei bekanntem
--    Datenbankinhalt per Woerterbuch auf Adressen zurueckrechnen). Die bisherigen Hashes
--    (ungesalzen, aus Admin-Anlagen) sind damit nie wieder vergleichbar:
--      * Konten verlieren den Hash und werden mit `identity_hash_legacy = 1` gekennzeichnet
--        (die maskierte Anzeige bleibt); sie sind fuer das Portal-Login nicht auffindbar.
--      * Sperreintraege (`access_bans`) mit altem Hash koennen nie mehr treffen und werden
--        entfernt; Sperren muessen mit dem neuen Hash neu gesetzt werden (Entfernen mit
--        Sperre).
--    Der Vorgang wird im Audit-Log festgehalten (nur Zahlen), falls etwas betroffen ist.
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

-- 2. Kontakt-Adresse des Inhabers fuer Benachrichtigungen (5.10: nur Daten, die fuer
--    Login und Benachrichtigung noetig sind): verschluesselt (AES-256-GCM, Schluessel aus
--    dem Keystore), nie im Klartext in Datenbank, Logs, Audit oder API.
ALTER TABLE access_accounts ADD COLUMN contact_sealed BLOB;

-- 3. Anmelde-Links des Portals: nur der Hash des Tokens (>= 256 Bit), kurzlebig, einmalig.
--    `email_hash` ist der HMAC der kanonisierten Adresse (je Adresse gilt nur der
--    juengste Link); die Zustelladresse liegt verschluesselt und verschwindet mit dem Link.
CREATE TABLE access_portal_links (
    token_hash   BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    email_hash   BLOB NOT NULL CHECK (length(email_hash) = 32),
    email_sealed BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) STRICT;

CREATE INDEX access_portal_links_email ON access_portal_links (email_hash);
CREATE INDEX access_portal_links_expires ON access_portal_links (expires_at);

-- 4. Ereignisse eines Accounts (Hinweise im Portal): nur Art und Akteur-Kategorie, nie
--    Adressen, Tokens oder IPs. Je Account werden die juengsten Eintraege behalten.
CREATE TABLE access_portal_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES access_accounts (account_id),
    at         INTEGER NOT NULL,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('owner', 'admin', 'system'))
) STRICT;

CREATE INDEX access_portal_events_account ON access_portal_events (account_id, id);
