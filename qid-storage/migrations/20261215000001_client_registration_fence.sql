ALTER TABLE authorization_codes ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
ALTER TABLE token_families ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
ALTER TABLE par_requests ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
ALTER TABLE device_authorization_grants ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
ALTER TABLE backchannel_authentication_grants ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
ALTER TABLE ciam_consent_grants ADD COLUMN client_registration_id TEXT NOT NULL DEFAULT '';
