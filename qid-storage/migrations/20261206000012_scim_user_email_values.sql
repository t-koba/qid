-- Derived from emails_json by the application, including on existing rows.
-- NULL means pending, even for users with no emails.
ALTER TABLE scim_users ADD COLUMN emails_indexed INTEGER;
CREATE INDEX idx_scim_users_emails_backfill ON scim_users (id) WHERE emails_indexed IS NULL;

CREATE TABLE scim_user_email_values (
    user_id TEXT NOT NULL REFERENCES scim_users(id) ON DELETE CASCADE,
    realm_id TEXT NOT NULL,
    email_key BYTEA NOT NULL
);
CREATE INDEX idx_scim_user_email_values_user ON scim_user_email_values (user_id);
-- Bound the indexed prefix for PostgreSQL and recheck the full binary key.
-- SQLite substr(empty_blob) is NULL.
CREATE INDEX idx_scim_user_email_values_lookup ON scim_user_email_values
    (realm_id, (COALESCE(substr(email_key, 1, 128), email_key)), user_id);
