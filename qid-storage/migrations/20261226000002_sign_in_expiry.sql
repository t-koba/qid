CREATE INDEX session_absolute_expiry ON sessions (absolute_expires_at, id);
CREATE INDEX token_family_expiry ON token_families (refresh_expires_at, id);
