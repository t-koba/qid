-- Bind canonical caseless UTF-8 as bytes: PostgreSQL uses bytea and SQLite
-- stores the bound values as blobs. This also preserves NUL in Enterprise strings.
ALTER TABLE scim_users ADD COLUMN user_name_filter_key BYTEA;
ALTER TABLE scim_users ADD COLUMN department_filter_key BYTEA;
ALTER TABLE scim_users ADD COLUMN employee_number_filter_key BYTEA;
ALTER TABLE scim_users ADD COLUMN cost_center_filter_key BYTEA;
ALTER TABLE scim_users ADD COLUMN organization_filter_key BYTEA;
ALTER TABLE scim_users ADD COLUMN division_filter_key BYTEA;
ALTER TABLE scim_groups ADD COLUMN display_name_filter_key BYTEA;

CREATE INDEX idx_scim_users_builtin_filter_backfill ON scim_users (id)
    WHERE user_name_filter_key IS NULL;
CREATE INDEX idx_scim_groups_builtin_filter_backfill ON scim_groups (id)
    WHERE display_name_filter_key IS NULL;

-- Preserve indexed name equality without changing the exact uniqueness rules.
-- Index only a bounded prefix; the predicate also verifies the whole key.
CREATE INDEX idx_scim_users_realm_user_name_filter ON scim_users (realm_id, substr(user_name_filter_key, 1, 128), id);
CREATE INDEX idx_scim_groups_realm_display_name_filter ON scim_groups (realm_id, substr(display_name_filter_key, 1, 128), id);
