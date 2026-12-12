ALTER TABLE aauth_agent_enrollments ADD COLUMN key_thumbprint TEXT;
CREATE INDEX aauth_agent_enrollment_thumbprint ON aauth_agent_enrollments (realm_id, person_server_issuer, key_thumbprint);
