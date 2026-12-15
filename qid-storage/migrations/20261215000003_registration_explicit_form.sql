-- Migrations 20261215000001/2 defaulted every pre-fence row to ''. CIMD
-- access tokens also used ''. Neither presence nor absence of a current
-- registration establishes issuance. Revoke or consume ambiguous rows and
-- store NULL without attributing them to any client; require fresh issuance.
-- Preserve nonempty bindings. Replace columns to remove NOT NULL and the
-- default on both SQLite and PostgreSQL.

UPDATE authorization_codes SET used = 1, id_token_verified_claims = NULL, userinfo_verified_claims = NULL WHERE client_registration_id = '';
ALTER TABLE authorization_codes RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE authorization_codes ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE authorization_codes SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE authorization_codes DROP COLUMN old_registration_id;

UPDATE token_families SET revoked = 1, userinfo_verified_claims = NULL WHERE client_registration_id = '';
ALTER TABLE token_families RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE token_families ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE token_families SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE token_families DROP COLUMN old_registration_id;

UPDATE par_requests SET used = 1 WHERE client_registration_id = '';
ALTER TABLE par_requests RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE par_requests ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE par_requests SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE par_requests DROP COLUMN old_registration_id;

UPDATE device_authorization_grants SET consumed = 1 WHERE client_registration_id = '';
ALTER TABLE device_authorization_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE device_authorization_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE device_authorization_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE device_authorization_grants DROP COLUMN old_registration_id;

UPDATE backchannel_authentication_grants SET consumed = 1 WHERE client_registration_id = '';
ALTER TABLE backchannel_authentication_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE backchannel_authentication_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE backchannel_authentication_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE backchannel_authentication_grants DROP COLUMN old_registration_id;

UPDATE ciam_consent_grants SET revoked = 1 WHERE client_registration_id = '';
ALTER TABLE ciam_consent_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE ciam_consent_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE ciam_consent_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE ciam_consent_grants DROP COLUMN old_registration_id;

UPDATE access_tokens SET revoked = 1 WHERE client_registration_id = '';
ALTER TABLE access_tokens RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE access_tokens ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE access_tokens SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE access_tokens DROP COLUMN old_registration_id;
