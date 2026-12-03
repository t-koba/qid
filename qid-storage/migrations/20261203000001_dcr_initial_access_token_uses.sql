-- Expiry comes from the token itself; leading with it indexes bounded cleanup.
CREATE TABLE IF NOT EXISTS dcr_initial_access_token_uses (
    expires_at TEXT NOT NULL CHECK (length(expires_at) = 20),
    fingerprint TEXT NOT NULL,
    registrations BIGINT NOT NULL CHECK (registrations BETWEEN 1 AND 4294967295),
    PRIMARY KEY (expires_at, fingerprint)
);
