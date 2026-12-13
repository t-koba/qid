CREATE TABLE aauth_replay_signatures (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    person_server_issuer TEXT NOT NULL,
    key_thumbprint TEXT NOT NULL,
    signature_digest TEXT NOT NULL,
    expires_at BIGINT NOT NULL CHECK (expires_at >= 0),
    PRIMARY KEY (realm_id, person_server_issuer, key_thumbprint, signature_digest)
);
CREATE INDEX aauth_replay_signature_expiry ON aauth_replay_signatures (expires_at, realm_id, person_server_issuer, key_thumbprint, signature_digest);
