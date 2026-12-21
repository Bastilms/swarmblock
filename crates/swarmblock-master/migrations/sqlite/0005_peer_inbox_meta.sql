-- Incoming queue now only as metadata (size, BLAKE3 hash of the payload); the full
-- payload remains only for adopted or observed decisions.
-- Existing rows keep their payload; the size is filled in afterwards.
ALTER TABLE peer_inbox ADD COLUMN payload_size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peer_inbox ADD COLUMN payload_hash BLOB;
UPDATE peer_inbox SET payload_size = length(payload);
