ALTER TABLE aauth_agent_enrollments ADD COLUMN key_thumbprint_checked INTEGER NOT NULL DEFAULT 0;
CREATE INDEX aauth_agent_enrollment_legacy_repair ON aauth_agent_enrollments (realm_id, person_server_issuer, agent_id) WHERE key_thumbprint IS NULL AND key_thumbprint_checked = 0;
