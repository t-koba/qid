CREATE TABLE aauth_person_token_interactions (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    person_server_issuer TEXT NOT NULL,
    interaction_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_key_thumbprint TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    resource TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','superseded')),
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    expires_at BIGINT NOT NULL CHECK (expires_at > created_at),
    decided_at BIGINT,
    PRIMARY KEY (realm_id, person_server_issuer, interaction_id),
    UNIQUE (realm_id, person_server_issuer, code_hash),
    CHECK (decided_at IS NULL OR decided_at >= created_at),
    CHECK ((status = 'pending' AND decided_at IS NULL) OR (status != 'pending' AND decided_at IS NOT NULL))
);
CREATE INDEX aauth_person_token_interaction_expiry ON aauth_person_token_interactions (expires_at, realm_id, person_server_issuer, interaction_id);
CREATE INDEX aauth_person_token_interaction_pending ON aauth_person_token_interactions (realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource, status);
CREATE TABLE aauth_person_token_consent_grants (
    realm_id TEXT NOT NULL REFERENCES realms(id) ON DELETE CASCADE,
    person_server_issuer TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_key_thumbprint TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    resource TEXT NOT NULL,
    granted_at BIGINT NOT NULL CHECK (granted_at >= 0),
    expires_at BIGINT NOT NULL CHECK (expires_at > granted_at),
    revoked_at BIGINT,
    PRIMARY KEY (realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource),
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);
CREATE INDEX aauth_person_token_consent_grant_expiry ON aauth_person_token_consent_grants (expires_at, realm_id, person_server_issuer, agent_id, agent_key_thumbprint, user_id, resource);
CREATE INDEX aauth_person_token_consent_grant_user ON aauth_person_token_consent_grants (realm_id, person_server_issuer, user_id);
