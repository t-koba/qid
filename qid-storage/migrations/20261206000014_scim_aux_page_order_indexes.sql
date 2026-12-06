CREATE INDEX idx_scim_devices_realm_id_sort
    ON scim_devices (realm_id, id);
DROP INDEX idx_scim_devices_realm;

CREATE INDEX idx_scim_event_subscriptions_realm_id_sort
    ON scim_event_subscriptions (realm_id, id);
DROP INDEX idx_scim_event_subscriptions_realm;
