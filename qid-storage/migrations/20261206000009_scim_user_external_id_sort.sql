-- Store exact UTF-8 bytes for case-sensitive Unicode code-point order.
ALTER TABLE scim_users ADD COLUMN external_id_sort_key BYTEA;
CREATE INDEX idx_scim_users_external_id_sort_backfill ON scim_users (id) WHERE external_id IS NOT NULL AND external_id_sort_key IS NULL;

-- Index a prefix to fit PostgreSQL's index entry limit; sort by the full key
-- within each prefix to preserve ordering for long external IDs.
-- SQLite substr returns NULL for an empty blob; keep empty keys distinct from NULL.
CREATE INDEX idx_scim_users_realm_external_id_sort ON scim_users (realm_id, (COALESCE(substr(external_id_sort_key, 1, 128), external_id_sort_key)));
