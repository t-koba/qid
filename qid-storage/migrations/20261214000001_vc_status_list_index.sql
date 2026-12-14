ALTER TABLE vc_credential_statuses ADD COLUMN status_list_index BIGINT;
CREATE INDEX IF NOT EXISTS idx_vc_credential_statuses_issuer_status_index
    ON vc_credential_statuses (issuer, status_list_index);
