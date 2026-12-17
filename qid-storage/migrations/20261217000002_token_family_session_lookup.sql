CREATE INDEX IF NOT EXISTS idx_token_families_realm_session
    ON token_families (realm_id, session_id, issued_at DESC)
    WHERE session_id IS NOT NULL;
