CREATE TABLE ciam_attestations (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    trust_framework TEXT NOT NULL,
    verified_at BIGINT NOT NULL CHECK (verified_at > 0),
    expires_at BIGINT NOT NULL CHECK (expires_at > verified_at),
    claims_json TEXT NOT NULL
);
CREATE INDEX ciam_attestations_expiry ON ciam_attestations (expires_at, user_id);
CREATE INDEX ciam_attestations_realm ON ciam_attestations (realm_id);
