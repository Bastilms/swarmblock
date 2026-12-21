-- Certificate renewal (milestone 12a): the previous serial number remains valid until
-- the old certificate expires (transition); `cert_renewed_at` is the
-- time of the last renewal (rate limit per client).
ALTER TABLE clients ADD COLUMN prev_cert_serial BLOB;
ALTER TABLE clients ADD COLUMN cert_renewed_at INTEGER;
