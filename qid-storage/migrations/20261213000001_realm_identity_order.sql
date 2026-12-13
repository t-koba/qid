CREATE INDEX idx_users_realm_id_sort ON users (realm_id, id COLLATE BINARY);
CREATE INDEX idx_service_accounts_realm_id_sort ON service_accounts (realm_id, id COLLATE BINARY);
CREATE INDEX idx_users_realm_email_sort ON users (realm_id, email COLLATE BINARY);
CREATE INDEX idx_service_accounts_realm_client_id_sort ON service_accounts (realm_id, client_id COLLATE BINARY);
