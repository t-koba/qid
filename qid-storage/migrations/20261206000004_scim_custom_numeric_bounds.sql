ALTER TABLE scim_users ADD COLUMN custom_numeric_bounds_json TEXT;
CREATE INDEX idx_scim_users_custom_numeric_backfill ON scim_users (id)
    WHERE custom_numeric_bounds_json IS NULL AND custom_attributes_json <> '{}';
