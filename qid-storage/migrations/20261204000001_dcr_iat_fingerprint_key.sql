-- Fingerprint is the unique quota key; expiry holds the max observed valid exp even before any successful registration.
CREATE TABLE IF NOT EXISTS dcr_initial_access_token_uses_new (
    fingerprint TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL CHECK (length(expires_at) = 20),
    registrations BIGINT NOT NULL CHECK (registrations BETWEEN 0 AND 4294967295)
);
INSERT INTO dcr_initial_access_token_uses_new (fingerprint, expires_at, registrations)
    SELECT fingerprint, MAX(expires_at), CASE WHEN SUM(registrations) > 4294967295 THEN 4294967295 ELSE SUM(registrations) END
    FROM dcr_initial_access_token_uses GROUP BY fingerprint;
DROP TABLE dcr_initial_access_token_uses;
ALTER TABLE dcr_initial_access_token_uses_new RENAME TO dcr_initial_access_token_uses;
CREATE INDEX IF NOT EXISTS idx_dcr_iat_uses_expires_at ON dcr_initial_access_token_uses (expires_at, fingerprint);
