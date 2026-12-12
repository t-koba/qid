ALTER TABLE authorization_codes ADD COLUMN id_token_verified_claims TEXT;
ALTER TABLE authorization_codes ADD COLUMN userinfo_verified_claims TEXT;
ALTER TABLE token_families ADD COLUMN userinfo_verified_claims TEXT
    CHECK (userinfo_verified_claims IS NULL OR refresh_expires_at IS NOT NULL);
CREATE INDEX authorization_code_selector_expiry ON authorization_codes (expires_at, code_hash)
    WHERE id_token_verified_claims IS NOT NULL OR userinfo_verified_claims IS NOT NULL;
CREATE INDEX token_family_selector_expiry ON token_families (refresh_expires_at, id)
    WHERE userinfo_verified_claims IS NOT NULL;
