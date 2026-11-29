-- Reverse index for persistent SAML NameIDs issued at SSO. Keys are one-way
-- digests; rows end with the issuing session's absolute expiry and are removed
-- by the bounded cleanup the SSO writer runs before each new binding.
CREATE TABLE IF NOT EXISTS saml_persistent_name_ids (
    lookup_key TEXT PRIMARY KEY,
    realm_id TEXT NOT NULL,
    sp_entity_id TEXT NOT NULL,
    name_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    pairwise_secret_fingerprint TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    CHECK (created_at >= 0 AND expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS saml_persistent_name_ids_expiry
    ON saml_persistent_name_ids (expires_at, lookup_key);
