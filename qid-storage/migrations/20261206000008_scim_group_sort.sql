-- Root Unicode collation keys, generated with the same algorithm as for Users.
-- Invalidate both key sets when the algorithm or its Unicode/CLDR data changes.
ALTER TABLE scim_groups ADD COLUMN display_name_sort_key BYTEA;
ALTER TABLE scim_groups ADD COLUMN external_id_sort_key BYTEA;
-- Every projected row has a display-name key; only unassigned external IDs stay NULL.
CREATE INDEX idx_scim_groups_sort_backfill ON scim_groups (id) WHERE display_name_sort_key IS NULL;

-- Index prefixes fit within PostgreSQL's index entry limit. ORDER BY then
-- compares the full keys, so even long values with the same prefix sort correctly.
CREATE INDEX idx_scim_groups_realm_display_name_sort ON scim_groups (realm_id, substr(display_name_sort_key, 1, 128));
CREATE INDEX idx_scim_groups_realm_external_id_sort ON scim_groups (realm_id, substr(external_id_sort_key, 1, 128));
