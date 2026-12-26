DROP INDEX authorization_code_selector_expiry;
CREATE INDEX authorization_code_expiry ON authorization_codes (expires_at, code_hash);
