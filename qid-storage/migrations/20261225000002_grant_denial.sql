ALTER TABLE device_authorization_grants ADD COLUMN denied_at BIGINT;
ALTER TABLE backchannel_authentication_grants ADD COLUMN denied_at BIGINT;
