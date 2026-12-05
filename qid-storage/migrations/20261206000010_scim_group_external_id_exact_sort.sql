-- Reuse the existing key column. The application replaces its contents with
-- exact UTF-8 keys in committed primary-key batches, then removes the cursor.
CREATE TABLE scim_group_external_id_sort_backfill (last_id TEXT);
INSERT INTO scim_group_external_id_sort_backfill (last_id) VALUES (NULL);

-- Keep empty UTF-8 keys distinct from NULL on SQLite, where substr on an empty
-- blob returns NULL. The full key still breaks ties beyond the indexed prefix.
DROP INDEX idx_scim_groups_realm_external_id_sort;
CREATE INDEX idx_scim_groups_realm_external_id_sort ON scim_groups (realm_id, (COALESCE(substr(external_id_sort_key, 1, 128), external_id_sort_key)));
