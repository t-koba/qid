-- Previously '' meant CIMD access tokens or pre-fence records. Bind those
-- with a matching registration first. Remaining '' becomes NULL (CIMD);
-- nonempty internal registration ids stay fenced. Replace the column to
-- remove both NOT NULL and its default on SQLite as well as PostgreSQL.

UPDATE authorization_codes SET client_registration_id = clients.id
FROM clients WHERE authorization_codes.client_registration_id = ''
    AND authorization_codes.realm_id = clients.realm_id AND authorization_codes.client_id = clients.client_id;
ALTER TABLE authorization_codes RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE authorization_codes ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE authorization_codes SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE authorization_codes DROP COLUMN old_registration_id;

UPDATE token_families SET client_registration_id = clients.id
FROM clients WHERE token_families.client_registration_id = ''
    AND token_families.realm_id = clients.realm_id AND token_families.client_id = clients.client_id;
ALTER TABLE token_families RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE token_families ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE token_families SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE token_families DROP COLUMN old_registration_id;

UPDATE par_requests SET client_registration_id = clients.id
FROM clients WHERE par_requests.client_registration_id = ''
    AND par_requests.realm_id = clients.realm_id AND par_requests.client_id = clients.client_id;
ALTER TABLE par_requests RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE par_requests ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE par_requests SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE par_requests DROP COLUMN old_registration_id;

UPDATE device_authorization_grants SET client_registration_id = clients.id
FROM clients WHERE device_authorization_grants.client_registration_id = ''
    AND device_authorization_grants.realm_id = clients.realm_id AND device_authorization_grants.client_id = clients.client_id;
ALTER TABLE device_authorization_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE device_authorization_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE device_authorization_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE device_authorization_grants DROP COLUMN old_registration_id;

UPDATE backchannel_authentication_grants SET client_registration_id = clients.id
FROM clients WHERE backchannel_authentication_grants.client_registration_id = ''
    AND backchannel_authentication_grants.realm_id = clients.realm_id AND backchannel_authentication_grants.client_id = clients.client_id;
ALTER TABLE backchannel_authentication_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE backchannel_authentication_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE backchannel_authentication_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE backchannel_authentication_grants DROP COLUMN old_registration_id;

UPDATE ciam_consent_grants SET client_registration_id = clients.id
FROM clients WHERE ciam_consent_grants.client_registration_id = ''
    AND ciam_consent_grants.realm_id = clients.realm_id AND ciam_consent_grants.client_id = clients.client_id;
ALTER TABLE ciam_consent_grants RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE ciam_consent_grants ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE ciam_consent_grants SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE ciam_consent_grants DROP COLUMN old_registration_id;

UPDATE access_tokens SET client_registration_id = clients.id
FROM clients WHERE access_tokens.client_registration_id = ''
    AND access_tokens.realm_id = clients.realm_id AND access_tokens.client_id = clients.client_id;
ALTER TABLE access_tokens RENAME COLUMN client_registration_id TO old_registration_id;
ALTER TABLE access_tokens ADD COLUMN client_registration_id TEXT CHECK (client_registration_id <> '');
UPDATE access_tokens SET client_registration_id = NULLIF(old_registration_id, '');
ALTER TABLE access_tokens DROP COLUMN old_registration_id;
