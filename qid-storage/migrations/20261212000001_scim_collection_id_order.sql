CREATE INDEX idx_scim_users_realm_id_sort
    ON scim_users (realm_id, id COLLATE BINARY);
CREATE INDEX idx_scim_groups_realm_id_sort
    ON scim_groups (realm_id, id COLLATE BINARY);
