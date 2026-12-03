-- First-conflict retention needs a zero-count row without consuming a registration.
CREATE TABLE IF NOT EXISTS dcr_initial_access_token_uses_zero_new (
    fingerprint TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL CHECK (length(expires_at) = 20),
    registrations BIGINT NOT NULL CHECK (registrations BETWEEN 0 AND 4294967295)
);
INSERT INTO dcr_initial_access_token_uses_zero_new (fingerprint, expires_at, registrations)
    SELECT fingerprint, expires_at, registrations FROM dcr_initial_access_token_uses;
DROP TABLE dcr_initial_access_token_uses;
ALTER TABLE dcr_initial_access_token_uses_zero_new RENAME TO dcr_initial_access_token_uses;
CREATE INDEX IF NOT EXISTS idx_dcr_iat_uses_expires_at ON dcr_initial_access_token_uses (expires_at, fingerprint);
