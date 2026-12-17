CREATE TABLE IF NOT EXISTS oidc_backchannel_logout_deliveries (
    id TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    client_registration_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    callback_uri TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT,
    sid TEXT NOT NULL,
    jti TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    available_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER,
    lease_token TEXT
);

CREATE INDEX IF NOT EXISTS idx_oidc_backchannel_logout_due
    ON oidc_backchannel_logout_deliveries (available_at, expires_at, id);

CREATE INDEX IF NOT EXISTS idx_oidc_backchannel_logout_expiry
    ON oidc_backchannel_logout_deliveries (expires_at, id);

CREATE INDEX IF NOT EXISTS idx_oidc_backchannel_logout_realm
    ON oidc_backchannel_logout_deliveries (realm_id);
