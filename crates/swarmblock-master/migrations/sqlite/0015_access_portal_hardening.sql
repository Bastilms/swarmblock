-- Access-Portal, Haertung (Befunde P-01, P-10).
--
-- 1. Versiegelte Portal-Daten (Kontaktadressen, Adressen in Anmelde-Links) werden ab jetzt
--    mit einem eigenen, aus dem Wurzelschluessel abgeleiteten Teilschluessel und einem
--    eigenen AAD-Praefix versiegelt (nicht mehr mit dem Wurzelschluessel und dem Kontext der
--    TOTP-Geheimnisse). Das Portal ist neu und hat noch keine Produktivdaten; statt
--    Bestandsdaten beim Start umzuschluesseln, werden die unter dem alten Schluessel
--    versiegelten Werte hier verworfen:
--      * Kontaktadressen werden beim naechsten Login des Inhabers neu erfasst (bis dahin
--        entfallen nur die Benachrichtigungs-Mails, die Hinweise im Portal bleiben);
--      * offene Anmelde-Links werden ungueltig (Anfrage einfach wiederholen).
--    Der Vorgang wird im Audit-Log festgehalten (nur Zahlen), falls etwas betroffen ist.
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

-- 2. Wartezeit nach einer Selbstloeschung (`[access.portal] reregister_cooldown`): kein
--    Sperreintrag, sondern ein eigener, zeitlich begrenzter Eintrag mit dem Identitaets-HMAC.
--    Er wird nach Ablauf geloescht (TECH_STACK 5.10) und enthaelt nichts anderes als den
--    Hash und zwei Zeitpunkte.
CREATE TABLE access_reregister_cooldowns (
    identity_hash BLOB PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at    INTEGER NOT NULL,
    until_at      INTEGER NOT NULL
) STRICT;

CREATE INDEX access_reregister_cooldowns_until ON access_reregister_cooldowns (until_at);
