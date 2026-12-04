ALTER TABLE scim_users ADD COLUMN custom_substring_keys_json TEXT;
CREATE INDEX idx_scim_users_custom_substring_backfill ON scim_users (id)
    WHERE custom_substring_keys_json IS NULL AND custom_attributes_json <> '{}';
