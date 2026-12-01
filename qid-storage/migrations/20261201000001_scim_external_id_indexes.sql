CREATE INDEX idx_scim_users_realm_external_id
    ON scim_users (realm_id, substr(external_id, 1, 128) COLLATE BINARY, id);

CREATE INDEX idx_scim_groups_realm_external_id
    ON scim_groups (realm_id, substr(external_id, 1, 128) COLLATE BINARY, id);
