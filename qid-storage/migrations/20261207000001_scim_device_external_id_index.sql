CREATE INDEX idx_scim_devices_realm_external_id
    ON scim_devices (realm_id, substr(external_id, 1, 128) COLLATE BINARY, id);
