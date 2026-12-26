-- Keep every issued pointer stable. Assign only missing indices, beyond
-- the issuer's highest slot; conflicting assignments must abort the upgrade.
CREATE TABLE indexed_vc_statuses (
    credential_id TEXT NOT NULL PRIMARY KEY,
    realm_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    issuer TEXT NOT NULL,
    status_list_uri TEXT NOT NULL,
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revocation_reason TEXT,
    revoked_at BIGINT,
    status_list_index BIGINT NOT NULL CHECK (
        status_list_index >= 0 AND status_list_index = CAST(status_list_index AS BIGINT)
    ),
    UNIQUE (issuer, status_list_index)
);

INSERT INTO indexed_vc_statuses
SELECT credential_id, realm_id, subject, issuer, status_list_uri, issued_at,
       expires_at, revoked, revocation_reason, revoked_at,
       COALESCE(status_list_index,
           COALESCE(MAX(status_list_index) OVER (PARTITION BY issuer), -1)
           + ROW_NUMBER() OVER (PARTITION BY issuer, status_list_index ORDER BY issued_at, credential_id COLLATE BINARY))
FROM vc_credential_statuses;

DROP TABLE vc_credential_statuses;
ALTER TABLE indexed_vc_statuses RENAME TO vc_credential_statuses;
CREATE INDEX idx_vc_credential_statuses_realm_subject ON vc_credential_statuses (realm_id, subject);
