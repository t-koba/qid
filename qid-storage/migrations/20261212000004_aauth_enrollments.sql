CREATE TABLE aauth_agent_enrollments (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    person_server_issuer TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key_jwk TEXT NOT NULL,
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    expires_at BIGINT NOT NULL CHECK (expires_at > created_at),
    revoked_at BIGINT,
    PRIMARY KEY (realm_id, person_server_issuer, agent_id)
);
CREATE INDEX aauth_agent_enrollment_expiry ON aauth_agent_enrollments (expires_at, realm_id, person_server_issuer, agent_id);
CREATE INDEX aauth_agent_enrollment_owner ON aauth_agent_enrollments (realm_id, person_server_issuer, user_id);
