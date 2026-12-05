-- Derived from members_json by the application, including on existing rows.
-- NULL means pending, even for groups with no members.
ALTER TABLE scim_groups ADD COLUMN members_indexed INTEGER;
CREATE INDEX idx_scim_groups_members_backfill ON scim_groups (id) WHERE members_indexed IS NULL;

CREATE TABLE scim_group_member_values (
    group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
    realm_id TEXT NOT NULL,
    member_key BYTEA NOT NULL
);
CREATE INDEX idx_scim_group_member_values_group ON scim_group_member_values (group_id);
-- BYTEA also retains embedded NULs. Bound the indexed prefix for PostgreSQL;
-- the query still checks the full key. SQLite substr(empty_blob) is NULL.
CREATE INDEX idx_scim_group_member_values_lookup ON scim_group_member_values
    (realm_id, (COALESCE(substr(member_key, 1, 128), member_key)), group_id);
