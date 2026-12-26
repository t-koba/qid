-- Target fields introduced as nullable must not silently decode as no target.
-- Retire records missing any part of their authorization binding first.
UPDATE authorization_codes
SET used = 1, resource = '[]', id_token_verified_claims = NULL,
    userinfo_verified_claims = NULL
WHERE resource IS NULL;

UPDATE access_tokens
SET revoked = 1, audience = COALESCE(audience, '[]'),
    resource = COALESCE(resource, '[]')
WHERE audience IS NULL OR resource IS NULL;

UPDATE token_families
SET revoked = 1, audience = COALESCE(audience, '[]'),
    resource = COALESCE(resource, '[]'), userinfo_verified_claims = NULL
WHERE audience IS NULL OR resource IS NULL;
