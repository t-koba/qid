-- Binary keys from root Unicode collation, not the database's text collation.
-- A change to the key algorithm or its Unicode/CLDR data requires a migration
-- that invalidates existing keys so startup backfill regenerates them.
ALTER TABLE scim_users ADD COLUMN user_name_sort_key BYTEA;
CREATE INDEX idx_scim_users_sort_backfill ON scim_users (id) WHERE user_name_sort_key IS NULL;

-- Index only a prefix to keep arbitrarily long usernames within PostgreSQL's
-- index entry limit. ORDER BY compares the full key after this prefix.
CREATE INDEX idx_scim_users_realm_user_name_sort ON scim_users (realm_id, substr(user_name_sort_key, 1, 128));
