# HTTP API Surfaces

This file lists routes wired by `qidd`. It is an operator/developer index, not a replacement for protocol specifications.

The route model follows the qid product boundary:

- OIDC/OAuth/SAML/FedCM routes expose qid as IdP, authorization server, and federation broker.
- SCIM/directory/device/workload routes expose qid as lifecycle and identity authority.
- Admin/IGA/risk routes expose qid as control plane.
- AuthZEN and `/pep/decision/v1/evaluate` expose qid as PDP for external PEPs.
- qid does not expose routing, TLS inspection, caching, mirroring, packet capture, or proxy data-plane APIs.

Many paths are configurable through `server.paths`. The table marks those as `configurable`.

Every JSON request body is a JSON object. A JSON body that is an array, or any
other shape, is rejected with HTTP 400 instead of being mapped positionally onto
the request fields. Bodies read through qid's shared object extractor require
unique member names at any depth: a duplicate name is rejected with HTTP 400
instead of keeping its last value. JSON PAR bodies and signed request object
payloads use the same strict parser. The token, revocation, introspection, CIBA,
device authorization, PAR, SAML and OIDC logout endpoints take form bodies.

## Error responses

Generic HTTP errors use JSON with an `error` field and retain their established
status codes. Unmarked diagnostic errors for configuration, cryptography,
storage, internal, and uniqueness failures use the stable codes `config_error`,
`crypto_error`, `storage_error`, `server_error`, and `conflict`, respectively,
instead of diagnostic detail. Client-actionable errors remain descriptive, as
do explicitly vetted public messages. Protocol-specific OAuth-style error
responses retain their protocol code and status, but replace diagnostic
`error_description` values with fixed safe text while preserving vetted public
and client-actionable messages.

## Health, readiness, keys

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | configurable `health`, default `/health` | Returns `ok`. |
| `GET` | configurable `ready`, default `/ready` | Returns `ready`. |
| `GET` | configurable `jwks`, default `/jwks` | Returns active JWKS. |

## OIDC discovery and browser-facing OIDC

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | configurable `well_known_openid_configuration`, default `/.well-known/openid-configuration` | Default realm OIDC discovery. |
| `GET` | `/realms/:realm/.well-known/openid-configuration` | Realm-scoped OIDC discovery. |
| `GET` | configurable `well_known_oauth_authorization_server`, default `/.well-known/oauth-authorization-server` | OAuth AS metadata. |
| `GET` | `/.well-known/oauth-authorization-server/realms/:realm` | Realm-scoped OAuth AS metadata. |
| `GET` | configurable `well_known_oauth_protected_resource`, default `/.well-known/oauth-protected-resource` | Protected resource metadata. |
| `GET, POST` | configurable `authorize`, default `/oauth2/authorize` | Authorization endpoint. Password login is subject to the shared account and realm admission caps; exhaustion returns `temporarily_unavailable` and issues no code. With an active push registration, password authentication starts a browser-bound push challenge and issues no code before signed approval; see [push-MFA continuation](oidc-authorization-continuation.md). |
| `POST` | `<authorize>/push/decision` | Record a device-signed push approval or denial; HTTP 204 records a decision but does not issue a code. |
| `POST` | `<authorize>/push/resend` | Same-browser, client-bound resend; stable display number and fresh nonce, unchanged validated continuation. |
| `POST` | `<authorize>/push/complete` | Complete the approved OIDC continuation from the same browser using its binding cookie; one-use device approval and validated request context are required. |
| `GET` | configurable `userinfo`, default `/oidc/userinfo` | UserInfo endpoint. |
| `POST` | configurable `logout`, default `/oidc/logout` | Logout. |
| `POST` | configurable `backchannel_logout`, default `/oidc/logout/backchannel` | Back-channel logout. |
| `GET` | `/session/check` | Session check iframe. |
| `GET` | `/realms/:realm/session/check` | Realm-scoped session check. |
| `GET` | `/.well-known/webfinger` | WebFinger discovery. |

Registered redirect, post-logout redirect, and front-channel logout URIs are validated: no wildcards, fragments or userinfo, HTTPS except true loopback HTTP, and no reserved response parameter name (`code`, `state`, `iss`, `error`, `error_description`, `response`) in the query; registrations carrying such a query are rejected.
At authorization, a public client may vary only the port of a registered
HTTP loopback-IP redirect URI; its IP literal, path, and query remain exact. The
actual redirect URI is stored with the code and must match exactly at token
redemption.

## OAuth

At token redemption, a supplied `redirect_uri` must exactly match the code's
registered value. By default it remains required; the realm configuration
`protocols.oauth.oauth2_1_code_redemption_client_ids` opts selected client IDs
into the OAuth 2.1 draft shape that omits it. Omission is accepted only for a
selected client and an S256-PKCE-bound code; PKCE alone does not identify a
client version. See [OAuth client configuration](configuration.md#oauth-21-code-redemption).

For [configured CIMD draft 03 trust](configuration.md#oauth-client-id-metadata-document-policy)
(exact clients or a realm boundary),
send a direct authorization request with the admitted document URL as `client_id`,
`response_type=code`, an exact document `redirect_uri`, S256 PKCE, one approved
`resource` and explicit approved `scope`. No `request`, `request_uri` or
`authorization_details` is supported for these clients. Realm JARM and DPoP
rules still apply. Discovery failures do not redirect.

Redeem with `grant_type=authorization_code`, `client_id`, `code` and
`code_verifier` (public authentication method `none`); include the same
`redirect_uri` unless this client ID is explicitly selected in
`oauth2_1_code_redemption_client_ids`, in which case it may be omitted.
Omit `audience` and `authorization_details`. The code binds the target and
permissions: omit `resource` and `scope` or repeat their exact values. qid fetches the document again and checks
the current redirect and policy before spending the code. Transient discovery
failure returns 503 `temporarily_unavailable`; invalid metadata returns 401
`invalid_client`. Success issues only an access token, never an ID or refresh
token. No other grant discovers clients.

Routes below are installed for OAuth. When `server.http_message_signatures.enabled` is true, token/introspection/revocation/DCR routes are placed behind HTTP Message Signature verification; public browser and approval routes remain unsigned.

Registration and management request bodies are capped by `server.max_dcr_request_bytes` (default 2 MiB). On signed routes the same limit bounds the signature layer's first content-digest read+hash: oversized signed bodies are rejected with HTTP 413 before signature verification, so they never reach parsing.

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | configurable `token`, default `/oauth2/token` | Token endpoint. |
| `POST` | configurable `introspect`, default `/oauth2/introspect` | Token introspection (RFC 7662). Requires confidential-client authentication before the token is examined; fails closed with 401 when no OAuth resource server authorizes the caller. |
| `POST` | configurable `revoke`, default `/oauth2/revoke` | Token revocation. |
| `POST` | configurable `dynamic_client_registration`, default `/oauth2/register` | Dynamic client registration. A client id the realm already holds is refused, and so is a client id another realm the deployment serves holds, because such an id names no single client. |
| `GET, PUT, DELETE` | configurable `dynamic_client_registration_management`, default `/oauth2/register/:client_id` | DCR management. RATs expire `server.dcr_registration_access_token_ttl_seconds` (default 3600 seconds, one hour) after issue; a successful GET/PUT can return a fresh RAT, which clients should retain. An expired public client cannot reuse or delete its registration until it is removed by other means, and re-registering creates a separate registration with a fresh client id rather than reclaiming the old one. |
| `POST` | configurable `device_authorization`, default `/oauth2/device_authorization` | Device authorization. |
| `POST` | `<device_authorization>/approve` | Authenticated device-flow approval. |
| `POST` | `<device_authorization>/deny` | Authenticated device-flow denial. |
| `GET` | configurable `device_verification`, default `/oauth2/device` | Device verification interaction page with approve and deny actions. User-code lookups are limited by the deployment's `server.device_verification_user_code_rate_limit`; the blank entry form is not counted. |
| `POST` | configurable `backchannel_authentication`, default `/oauth2/backchannel-authentication` | CIBA back-channel authentication. |
| `GET, POST` | `<backchannel_authentication>/approve` | CIBA decision context (`GET ?auth_req_id=...`, matching browser session only) and approval (`POST`). |
| `POST` | `<backchannel_authentication>/deny` | Authenticated CIBA denial. |
| `POST` | `/oauth2/challenge` | OAuth challenge helper (see below). |
| `POST` | configurable `par`, default `/oauth2/par` | Pushed Authorization Request, installed when PAR is enabled. |

Device authorization, verification, approval and denial responses use `Cache-Control: no-store`. The verification GET also serves HEAD; submitted user-code lookups that exceed the configured per-peer budget receive HTTP 429.

Ordinary JWT-bearer grants accept an assertion `aud` equal to the realm issuer
or token endpoint; SAML-bearer grants accept the same values in each
`AudienceRestriction`, while the SAML bearer `Recipient` must still be the
token endpoint. Identity-chaining grants accept exactly one of those same two
audiences; qid-issued grants use the realm issuer. Token-exchange JWT and SAML subject/actor tokens remain
token-endpoint-only. This does not change `private_key_jwt` client
authentication, which requires the realm issuer as its sole audience.

### Cross-domain identity chaining

The optional [RFC 10092](https://www.rfc-editor.org/rfc/rfc10092.html) profile
issues a short-lived JWT authorization grant only when the source realm's
`protocols.oauth.identity_chaining` enables the exact destination and requester.
Use the token-exchange grant with a qid access-token subject,
`requested_token_type=urn:ietf:params:oauth:token-type:jwt`, one configured
`audience`, and an explicit scope. The scope must be in both the subject token
and the destination policy; this profile accepts neither `resource` nor
`authorization_details`. The response has `issued_token_type` set to the JWT
Token Type URI and `token_type` set to `N_A`; it is not an access token and has
no refresh token.

At the destination, present that grant through the JWT-bearer grant. The
redeemer authenticates independently and must be named in the trusted issuer's
`requester_client_ids`; the assertion signature must verify against that
issuer's configured public JWKS, `iss` must match exactly, and `aud` must be
either the exact destination realm issuer or its token endpoint (never multiple
audiences). Grants are single-use per issuer `jti`
and must fit the destination's configured maximum lifetime. The destination
then applies its ordinary access-token audience and scope policy and issues no
refresh token for this grant flow.

The profile transcribes only a pairwise pseudonymous subject, a scope ceiling,
and optional `act` and `cnf`, plus the required `urn:qid:identity-chaining`
profile marker (`v1`) that distinguishes grants from ordinary access tokens;
it does not map external subjects to local accounts or pass arbitrary claims. Source and destination trust and key
configuration are independent and static. The metadata field
`identity_chaining_requested_token_types_supported` is advertised only when
at least one source destination is configured. See [configuration](configuration.md#oauth-identity-chaining)
for the trust fields and default lifetime.

### Step-up challenge helper

`POST /oauth2/challenge` takes a JSON object with `access_token` plus
optional `acr_values` (string array) and `max_age` (unsigned integer). It
inspects the stored access-token record and mutates no token or session.
Unknown, expired, or revoked tokens return `401 {"error":"invalid_token"}`.
Otherwise a satisfied check returns `200 {"active":true,"acr":...}`; an unsatisfied one
returns `401 {"error":"insufficient_auth_strength"}` echoing the requested
`max_age` and, when an ACR requirement applied, the required `acr_values`
with a matching `claims.id_token.acr` hint.

An explicit `acr_values` list is checked against the stored ACR (a missing
stored ACR reads as `urn:qid:acr:low`). With no `acr_values` and no
`max_age`, the helper keeps its historical `["phr"]` default. With no
`acr_values` but an explicit `max_age`, it checks freshness alone and
imposes no ACR requirement. With both present, both must hold.

An explicit `max_age` is evaluated against the stored access-token
`auth_time`: freshness requires `auth_time` present, not in the future, and
`now - auth_time <= max_age`. A missing or future `auth_time`, or an
elapsed time past `max_age`, fails closed with
`insufficient_auth_strength`. This is a small helper over the stored record,
not full RFC 9470 conformance.

### Token introspection

The default response is RFC 7662 JSON. Introspection requires a confidential
client registered in the selected resource server's
`introspection_client_ids`; qid authenticates that caller before looking up the
token. A caller that requests the RFC 9701 representation must also authenticate;
that request receives HTTP 400 on authentication failure rather than falling
back to unsigned JSON.

To request the signed representation, enable both
`realms[].protocols.oauth.introspection.enabled` and
`realms[].protocols.oauth.introspection.jwt_response`, then send
`Accept: application/token-introspection+jwt`. Set
`realms[].protocols.oauth.introspection.signed_response_alg` to the active
signer's `RS256`, `ES256`, or `EdDSA` algorithm (the documented default is
`RS256`). If the caller is allowed to introspect more than one configured
resource server, include `audience` or `resource` in the form body so exactly
one authorized resource server is selected. The signed response is bound to
that server's audience, carries `Content-Type: application/token-introspection+jwt`
and JWT `typ: token-introspection+jwt`, and contains the RFC 7662 response
inside `token_introspection`. Inactive or not-for-this-server tokens produce
only `{"active":false}` in that nested object.

A signer/configuration error returns an error and never downgrades to JSON. The
standard response is marked `Cache-Control: no-store`; encryption is not
implemented or advertised. The existing proprietary
`response_format=jwt` JSON envelope remains separate and unchanged. The realm
setting controls the signing algorithm; DCR rejects per-client
`introspection_signed_response_alg` overrides.

### Dynamic client registration

DCR is disabled by default. To enable protected registration and cap each
initial access token (IAT) at one successful registration, set these fields
under the realm's `protocols.oauth`:

```yaml
dynamic_client_registration:
  enabled: true
  initial_access_token_max_registrations: 1
```

The limit accepts `1` through `4294967295`. Omit it for unlimited reuse until
the token expires, as with the shorthand `dynamic_client_registration: true`;
without a cap no `jti` is required. With a cap, the IAT must carry a nonempty
verified `jti`; a missing or blank `jti` is rejected with HTTP 401 before storage.
Only registrations committed while the limit is configured are counted. A
validation failure or a duplicate client ID does not consume a use and retains
its existing error response. An otherwise valid new registration with an
exhausted token returns HTTP 401; deleting a client does not restore quota.
A fresh valid IAT can register the deleted client's ID when it is available.
Issue a fresh grant (unique `jti`) for an independent quota; equivalent valid
JWT header/signature encodings of the same claims/`jti` share one quota entry,
while a fresh `jti` is a distinct grant. For one `jti`, qid keeps the counter
until the greatest valid `exp` observed, including attempts that conflict or
hit the quota. If the first attempt conflicts, qid records the expiry with a
count of zero; a later success uses one registration without shortening retention.

The limit does not enable or restrict tokenless registration
(`allow_open_registration: false` by default) and does not apply to DCR
management or its registration access tokens. qid stores only a domain-separated
SHA-256 fingerprint over realm, verified issuer, and exact `jti`, plus the
registration count and the latest-observed token expiry — never bearer bytes or
the raw `jti`.
With file storage, each metered write that persists quota state—including a
first conflict—reclaims up to 100 expired counters inside the same lock and
single serialization; schedule
[`qid-worker push-cleanup`](operations.md#push-and-protocol-state-cleanup)
for idle cleanup of any remainder.

Tokenless (open) registration has its own optional persistent admission
threshold, `open_registration_max_clients` (absent by default, meaning
unlimited). It is an admission threshold, not an inventory invariant: while
the realm's live client count is at or above the value, further tokenless
`POST` requests are refused with HTTP 409. The count covers ALL live client
records in the realm, however created, so deleting a client frees a slot
and re-registering a deleted public client ID is allowed while under the
threshold. Protected IAT registrations are never gated by it and may bring
the total above the value; tokenless registration then stays refused until
deletions bring the count back below it, so a realm populated by protected
registrations can refuse its first tokenless registration. The count is
persisted per realm rather than kept in process memory, so it holds across
replicas sharing the same store. It does not apply to DCR management. It is
admission control on tokenless client creation, not throttling of request
rate.

#### Pairwise client registration

A DCR `POST` requesting `subject_type: pairwise` is rejected with HTTP 400:
a new record's random immutable `id` cannot be pre-enrolled. The operator must
first review the exact record `id` (`Client.id`) in the admin clients listing
(`GET /admin/api/v1/:realm/clients`) and add `record-id: host` to that realm's
[`pairwise_sector_memberships`](configuration.md#realms). After qidd loads the
updated config, the client uses its registration access token to `PUT` pairwise
metadata. Management `PUT`
checks only the authenticated record's own `id` plus sector-metadata
consistency. The binding is never keyed by public `client_id`, which a caller
chooses on `POST` and can reuse after `DELETE`. The host-only binding must match the host of
`sector_identifier_uri` if supplied, otherwise of the first entry in
`redirect_uris`. If neither is supplied, the public `client_id` itself must
equal the configured host, but the binding key remains the record `id`. A
missing or mismatched binding returns HTTP 400. Sharing a sector requires a
separate entry for each record `id` with the same host; matching another
record's sector URI or redirect host is not enough. Re-registering a deleted
public `client_id` creates a new record `id` that inherits no membership.

A supplied `sector_identifier_uri` is syntax-checked as an HTTPS URL with a
host, and is required for pairwise clients with multiple redirect hosts. qid
never fetches the URI or checks its redirect list. The URI is not proof of
host control or membership. Use protected DCR: a binding does not authenticate
the party requesting any public ID.

All access-token issuance for a pairwise registration fails closed when its
record binding is missing or no longer matches persisted metadata. Only the
configured host is used to derive the pairwise subject. qid persists that
subject with the access token and refresh family, and UserInfo returns the
subject established for that grant rather than recomputing it from current
metadata. A valid sector change therefore leaves existing grants consistent
with their ID tokens; refresh retains the original grant's subject, while a new
authorization uses the new sector. UserInfo still validates the current
client-record enrollment and fails closed when it is missing or inconsistent.
Legacy pairwise access tokens without a persisted subject also fail closed and
require reauthorization. Public-client subjects are unaffected.

### Token and pushed authorization requests

Every response from the token endpoint, successful or erroneous, carries
`Cache-Control: no-store` and `Pragma: no-cache`. DPoP-Nonce challenges keep
their existing semantics; the client-authentication error values and
`WWW-Authenticate` behavior are described below.

POST UTF-8 `application/x-www-form-urlencoded` bodies to the discovered
`pushed_authorization_request_endpoint`. PAR also accepts JSON objects
(`application/json` or `application/*+json`). Send one `Content-Type` with no
charset or `charset=UTF-8`. Form parameter names must be non-empty and unique
after decoding; malformed escapes and invalid UTF-8 are rejected. Send form
`authorization_details` as a JSON value encoded as a single form field;
duplicate JSON member names are rejected at any depth. Send `max_age` as
unsigned decimal digits in form data and as an unsigned JSON integer in JSON
bodies. In both formats `claims` is a string containing a JSON document;
JSON parameters must not use `null` (omit optional parameters instead).

Before issuing a `request_uri`, qid checks the signed object (if present),
registered redirect URI, response type, PKCE and client policy. It repeats
these checks at authorization. With `request`, send only `client_id` and
client authentication alongside the object in the body.

PAR preserves the supported authorization parameters for the authorization
endpoint and rejects unsupported names. Use the returned `request_uri` at the
authorization endpoint; do not include it in a push. Send the matching `client_id`
and `request_uri` in the browser. Browser parameters may repeat, but cannot
add to or change, the pushed authorization parameters. A signed `request`
object must contain the authorization parameters itself; push it rather than
sending both `request` and `request_uri` in the browser. With a signed request,
put `dpop_jkt` inside the object or bind the key through a DPoP proof header. Body credentials
(`client_secret`, `client_assertion`, and `client_assertion_type`) are used only
for PAR client authentication and are not stored with the request parameters.

A pushed `nonce` is returned in the ID token. `prompt=login` forces interactive
authentication, and `max_age` limits reuse of a browser session (`0` always
forces reauthentication). An unmet essential `id_token.acr` in `claims` blocks
session reuse and fails a password login that cannot satisfy it. `acr_values`
alone does not block session reuse, but a password login whose ACR is not in the
requested list fails. A pushed `resource` selects the configured resource
server audience when the authorization code is exchanged for tokens.

With HTTP Basic client authentication at the token and PAR endpoints, qid
form-decodes the Base64-decoded username and password each exactly once per
RFC 6749 §2.3.1 (`+` to space, `%XX` to byte, UTF-8 required); malformed
escapes or raw `&`/`=` separators fail client authentication. Duplicate
`Authorization` fields are rejected at both the token and PAR endpoints, as are
duplicate PAR PEP mTLS metadata fields. Token and introspection mTLS binding has
two alternative sources, not a
cumulative set of client requirements. `qidd` strips caller-supplied native
fields and synthesizes `x-qid-native-mtls-x5t-s256` and
`x-qid-native-mtls-proof` from a verified TLS peer; clients do not send those
native fields themselves. A caller behind an authenticated PEP may instead
send `x-qid-mtls-x5t-s256`. qid uses a valid native binding first and consults
PEP metadata only when no native binding is present, and returns no binding
when neither source is supplied. Whichever source supplies a header, that
field must appear once with a UTF-8 value; duplicate or non-UTF-8 field lines
are rejected rather than selecting one.

For client-authentication failures at the token endpoint only, qid uses the
stable error values of RFC 6749 §5.2: `invalid_client` (HTTP 401, with the fixed
description `Client authentication failed.`), `invalid_request` (HTTP 400, when
more than one client authentication method is presented), and
`unauthorized_client` (HTTP 400, when the authenticated client is not
registered for the requested grant type). An `invalid_client` response to a
request with one usable `Authorization` header challenges with that header's
scheme (`Basic realm="qid"` for Basic); a missing, duplicated or malformed
header yields no challenge, and no Bearer invalid-token challenge is emitted
here. The same §5.2 vocabulary is used for a small set of unambiguous token
errors: `unsupported_grant_type` for an unknown grant, `invalid_request` for a
missing or malformed token parameter (including form extraction failures),
`invalid_grant` for an invalid, expired, revoked or mismatched authorization
code or refresh token, for an invalid or replayed JWT bearer assertion, and for
an invalid JWT token-exchange subject validated by the shared validator, and
`invalid_scope` when a requested scope exceeds the grant's ceiling. Errors
outside this explicit mapping keep qid's existing values, and DPoP-Nonce
challenges are unchanged. This is scoped §5.2 behavior only, not a broader RFC
6749 conformance claim.

An explicit `audience` or `resource` at the token endpoint must match a
registered `protocols.oauth.resource_servers` target. An untargeted grant keeps
the client-id audience fallback, whether or not the realm configures resource
servers, while an explicit target that matches no registered server is
rejected. A resource server that
verifies tokens locally should not accept an audience qid did not validate
against its configuration. Re-resolution applies when a refresh token mints a
new access token; it does not revoke access tokens already issued, which an
offline verifier may continue to accept until they expire.

### Refresh token expiration

Every token response that carries a `refresh_token` also carries
`refresh_token_timeout` and `authorization_expires_in`, following
[draft-ietf-oauth-refresh-token-expiration-03](https://datatracker.ietf.org/doc/draft-ietf-oauth-refresh-token-expiration-03/)
(which is work in progress, not an RFC). Responses without a refresh token
carry neither field. `refresh_token_timeout` is the idle window in seconds
before the returned refresh token itself expires (`refresh_token` `exp` minus
now: `min(now + refresh_token_ttl_seconds, family deadline) - now` as signed).
`authorization_expires_in` is the remaining lifetime of the whole grant in
seconds (family deadline minus now). The family deadline is fixed at issuance
to `now + refresh_token_ttl_seconds` and rotation never extends past it, so
both reported values match enforcement exactly. For a normally issued
grant the family deadline is issuance plus `refresh_token_ttl_seconds` and
every replacement is clamped to it, so with an unchanged TTL both fields
report the same remaining duration (`refresh_token_timeout ==
authorization_expires_in`), shrinking together toward the deadline. The
fields diverge only when the applicable idle TTL falls below the remaining
family lifetime — for example after the realm's `refresh_token_ttl_seconds`
is reduced mid-life — in which case `refresh_token_timeout` reports the
shorter idle window while `authorization_expires_in` still reports the
stored deadline. Redemption requires both the signed token and its family to
be unexpired, without extending either timeout for clock skew. The issuer,
client and subject must match the grant, and a linked browser session must
still be active for that subject in that realm. The same session check applies
when redeeming an authorization code, including for access-only CIMD clients. Earlier
invalidation (revocation, linked-session expiry, reuse detection) can end
the grant before either elapses. The OAuth authorization-server metadata unconditionally
advertises `refresh_token_expiration_types_supported:
["authorization", "token_timeout"]`. Refresh tokens cannot be introspected
(introspection accepts access tokens only), so these values appear in token
responses only, never in introspection responses.

### Token exchange actor chains

For token exchange with an `access_token` subject token, qid reads the `act`
claim of JWT-format subject tokens. When the exchange has no `actor_token`, the
prior `act` is carried into the issued token. When it has a validated
`actor_token`, the prior `act` is nested under the new actor object's `act`
member: the new actor is outermost and earlier actors remain nested history
(RFC 8693 section 4.1). A non-object `act` is rejected with 400. Opaque-format
qid access tokens carry no `act` claim for `decode_access_token` to read, so
there is no prior actor to preserve when an opaque token is the subject. This
describes qid's handling of its own tokens; broader RFC 8693 conformance is not
claimed.

### Migrating `private_key_jwt` client assertions

At the token, PAR, and device authorization endpoints, set `aud` to the exact issuer identifier advertised by the authenticated client's realm, either as a string or as a one-element array. The issuer is matched exactly, including any trailing slash. Assertions using a token, PAR, or device authorization endpoint URL, a different realm's issuer, or an array containing additional values are rejected. Clients previously using endpoint audiences must update their assertion configuration before upgrading; there is no endpoint-audience fallback. A client that reuses one key pair and `client_id` across authorization servers while addressing them by token-endpoint URLs is exposed to audience-injection replay: a malicious AS can advertise the honest AS's token endpoint as its own, collect an assertion addressed to that URL, and replay it at the honest AS (October 2026 Internet-Draft `draft-ietf-oauth-security-topics-update` §2.1.2.1). Issuer-only audiences prevent that replay; the draft is work in progress and this note makes no conformance claim. A missing JWT `typ` header remains accepted; clients may send `typ=client-authentication+jwt`. Existing signature, expiration and replay requirements continue to apply.

## Session, email magic link, SMS recovery, WebAuthn, TOTP, and push MFA

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | configurable `auth_password`, default `/api/v1/:realm/auth/password` | Password authentication. A login is admitted before any credential is verified: the submitted email's admission count follows the realm's `password.max_failed_attempts` within `password.lockout_duration_seconds`, and the realm's admission count follows the realm's `password.max_failed_attempts_per_realm` within the same window; a successful login gives back the admission it spent on the address and on the realm. A refused admission, a locked account, and a realm that has spent its budget of failed password logins answer `429 Too Many Requests`. An active push registration returns HTTP 202 and requires signed approval before a session is created; see [registered push MFA](password-push-login.md). |
| `POST` | `<auth_password>/push/decision` | Record a registered device's signed approve/deny decision. HTTP 204 is not session creation. |
| `POST` | `<auth_password>/push/resend` | Same-browser bounded resend with nonce rotation and stable display transaction number; never approval. |
| `POST` | `<auth_password>/push/complete` | Complete an approved password login from the same browser using the binding cookie; replay, expiry, revocation, and wrong-browser use are rejected. |
| `POST` | `<auth_password>/push/registrations/start` | Start account-owned device enrollment with a recent authenticated session, opaque destination, non-secret device name and platform, and public P-256 JWK. |
| `POST` | `<auth_password>/push/registrations/finish` | Activate the new device only after same-session, destination-bound signed proof. |
| `GET` | `<auth_password>/push/registrations` | List the caller's enrolled devices (registration ID, device name, platform, creation time, active/revoked status) with an authenticated account session; available when push delivery is disabled. Never returns destinations or key material. |
| `POST` | `<auth_password>/push/registrations/revoke` | Revoke an enrolled device using a recently reauthenticated owner session. |
| `POST` | configurable `auth_email_magic_link_send`, default `/api/v1/:realm/auth/email-magic-link/send` | Email selector only: `{"email":"alice@example.com"}`; unknown fields/redirects are rejected. Always generic `202` for valid requests, with the browser-binding cookie, independent of eligibility/delivery. No recipient, ID, expiry or secret is returned. |
| `GET` | configurable `auth_email_magic_link_verify`, default `/api/v1/:realm/auth/email-magic-link/verify` | Confirmation page only, never session creation or challenge consumption. Reads `#challenge_id.token`, clears fragment history and POSTs only on explicit button click. Open in the requesting browser. |
| `POST` | same configurable `auth_email_magic_link_verify` | `{"challenge_id":"...","token":"..."}` plus the binding cookie; no extra fields. Success sets the configured session cookie and returns only `{"status":"authenticated"}`. Invalid/expired/replayed/foreign credentials return uniform `401 {"status":"authentication_failed"}` without a session cookie. |
| `POST` | `<auth_password>/recovery/sms/send` | Explicit, default-disabled recovery only: `{"user_id":"account-id"}`. Unknown fields rejected; destinations are operator-enrolled out of band, never request-supplied. Generic `202` with an opaque `challenge_id` and a same-browser binding cookie, independent of eligibility and delivery; no enrolled phone number or code is returned. See [SMS recovery](password-push-login.md#sms-recovery). |
| `POST` | `<auth_password>/recovery/sms/redeem` | `{"user_id":"...","challenge_id":"...","code":"..."}` plus the binding cookie; no extra fields. Durable one-use with bounded attempts, server-time expiry, and cross-owner, wrong-browser and foreign-purpose rejection. Success sets the configured session cookie with recovery assurance and returns `{"status":"recovered"}`; failures return uniform `401 {"status":"recovery_failed"}`. Provider acceptance never counts as approval. |
| `POST` | configurable `auth_session_refresh`, default `/api/v1/:realm/auth/session/refresh` | Refresh browser session. |
| `POST` | configurable `auth_session_revoke`, default `/api/v1/:realm/auth/session/revoke` | Revoke browser session. |
| `POST` | configurable `auth_webauthn_start`, default `/api/v1/:realm/auth/webauthn/start` | WebAuthn registration start; requires a live browser session whose user matches the email in the request and belongs to the path realm. |
| `POST` | configurable `auth_webauthn_finish`, default `/api/v1/:realm/auth/webauthn/finish` | WebAuthn registration finish; requires the same browser session and its user ID in the request. Registration does not grant admin roles or elevation. |
| `POST` | configurable `auth_webauthn_auth_start`, default `/api/v1/:realm/auth/webauthn/auth/start` | WebAuthn auth start. |
| `POST` | configurable `auth_webauthn_auth_finish`, default `/api/v1/:realm/auth/webauthn/auth/finish` | WebAuthn auth finish. |
| `POST` | configurable `auth_webauthn_discoverable_start`, default `/api/v1/:realm/auth/webauthn/discoverable/start` | Discoverable credential auth start. |
| `POST` | configurable `auth_webauthn_discoverable_finish`, default `/api/v1/:realm/auth/webauthn/discoverable/finish` | Discoverable credential auth finish. |
| `POST` | `/api/v1/:realm/auth/totp/enroll` | Begin TOTP enrollment or replacement. Requires a live browser session in the path realm; no fresh reauthentication (step-up) is required, unlike push registration changes (`recent_reauth_seconds`). Ordinary live-session possession is therefore the accepted assurance for establishing a first TOTP credential as well as for replacing one. The new secret is stored inactive until confirmed. |
| `POST` | `/api/v1/:realm/auth/totp/verify` | Verify a TOTP code: confirms a pending enrollment/replacement by activating the new credential, replacing any previous one. |
| `POST` | `/api/v1/:realm/auth/totp/authenticate` | TOTP authentication. |

Browser session cookies may share a name across realms (the default is
`__Host-qid`). A successful login in realm A creates a fresh random A session
and may replace that shared cookie, but regeneration only revokes an old
session owned by A. A stored realm-B session is left unchanged. Session refresh
and revoke require a session in the path realm: missing or foreign sessions
return `401`, without clearing the cookie.
Refresh checks realm, revocation and both deadlines atomically with the idle
update. It never changes the absolute deadline.
RP-Initiated Logout accepts `GET` and `POST` and selects its realm from the
validated hint/client, not from the cookie. Without `id_token_hint`, a
resolvable `client_id` is required and both methods show the signed confirmation
page; an unbound hint also requires confirmation or fails closed when no
client can be resolved; only a hint whose `sid` matches the active browser
session bypasses confirmation, and an expired hint is accepted only when its
`sid` matches the current browser cookie (an inactive session still needs
confirmation). The confirmed request
is bound to the same live realm session (or to no session on both requests), and
uses only its signed parameters. A foreign session supplies neither user
identity nor `sid` for notifications, is not
revoked, is not used as a notification recipient, and its shared cookie is
preserved. Same-realm logout revokes the session and clears the cookie.
Front-channel iframe notifications are emitted only when
the selected realm's `protocols.oidc.logout.frontchannel` switch is enabled;
back-channel callbacks are independently controlled by
`protocols.oidc.logout.backchannel` and require a same-realm session identity. If
adding a callback batch would exceed the realm's
`protocols.oidc.logout.max_pending_deliveries`
limit, local revocation still commits but none of that batch is queued: the
endpoint returns HTTP 503 with a warning HTML response (not a redirect) stating
that local qid logout completed but the back-channel callback batch was not
queued, carrying any eligible front-channel iframes and, only when a validated
`post_logout_redirect_uri` exists, an escaped continue link. Ordinary storage or
commit errors remain error responses without clearing the cookie or claiming
success. For admitted batches, callback intents are committed atomically with
local revocation and dispatched asynchronously; the browser response does not
wait for endpoint health or an available callback slot. The worker uses at most
`server.notification.max_concurrent_deliveries` requests in flight and a
five-second timeout per request; the callback pool does not discard recipients
for lack of a slot. Context-free administrative/CLI session operations remain
unscoped.

The magic-link send and verify POSTs are not CSRF-exempt. Browser initiation must
be same-origin with qid so the binding cookie is set; an external application
needs a same-origin proxy until qid defines a registered-client flow.

WebAuthn ceremonies are single-use and live for five minutes, the timeout the
ceremony options advertise. A realm holds at most 4096 live ceremonies per
ceremony kind, so an unauthenticated caller of the discoverable start route
cannot grow the ceremony state without limit. The discoverable finish route
consumes the ceremony before it reads the realm's user table, so a finish
without a live ceremony is refused without reading the realm.

## Admin API

Every matched `/admin/api/v1` response carries `Cache-Control: no-store`,
including authorization failures; browsers and intermediaries must not store
administrative data. Admin mutations also require admin authorization checks and,
depending on config, reason, step-up, approval, or break-glass controls.

### Browser-session elevation

`POST /admin/api/v1/:realm/elevation` exchanges the configured realm's browser-session
cookie (`realms[].sessions.browser.cookie_name`, default `__Host-qid`) for a bounded
admin elevation. No request body or identity, role, ACR, AMR, auth-time or session-proof
headers are needed or trusted. Supply `x-qid-admin-reason` when
`admin.security.require_reason` is enabled (the default).

The source must be an active, non-revoked stored session for the path realm and a
stored user of that same realm. Its user must already have an `Admin` membership
whose tenant exactly matches the stored realm-to-tenant binding; configuration alone
does not supply that binding. This endpoint never creates membership or promotes a
user. With `admin.security.require_step_up` enabled, the **stored session** must have
exactly `required_acr` and at least one of `required_amr` (defaults: `phr` and
`webauthn`). Authentication time also comes only from the stored session; no separate
authentication-age rule is applied.

A successful response is `200 OK` with `Cache-Control: no-store`:

```json
{"admin_session_id":"<server-generated elevation ID>","expires_at":1800000000}
```

`expires_at` is Unix time in seconds, no later than issuance time plus
`admin.security.max_elevation_seconds` (default 900), the source session's idle
expiry, or its absolute expiry. An elevation with no usable lifetime is refused.
Send the returned `admin_session_id` as `x-qid-admin-session-id` on protected admin
requests; the browser cookie itself is not that header's value. Treat both values
as bearer credentials: do not log them or persist them in caches. Each admin control
header that is supplied (`x-qid-admin-reason`, `x-qid-admin-session-id` and
`x-qid-admin-approval-id`) must appear as a single UTF-8 field line; repeated or
non-UTF-8 field lines are rejected rather than reading the first. Whether a header
is required is a separate decision of the endpoint and configured policy: the
exchange requires reason when `admin.security.require_reason` is enabled, while
protected mutations may require a reason and, when enabled, an approval. Exchange
responses, including denials, are marked `no-store`.

The exchange records an `admin.elevation.issue.intent` audit event before
storing the elevation; neither bearer value is included. When `admin.audit_fail_closed` is enabled, audit failure
prevents issuance. The elevation remains bound to its exact source session;
protected routes recheck source validity and current stored roles.
**Approval policy remains in force:** the exchange neither requires nor consumes
an approval and does not bypass mutation authorization. Protected mutations still
require their configured reason and, when enabled, a valid
`x-qid-admin-approval-id`; their existing approval-consumption rules are unchanged.

### Admin overview

`GET /admin/ui` serves a self-contained HTML page with no external assets. The shell
itself requires no authentication because it contains no data. An administrator enters
a realm and can either load the overview with an existing browser session or sign in
in the page. Password sign-in uses the configured `auth_password` route; passkey
sign-in uses the configured `auth_webauthn_auth_start` and
`auth_webauthn_auth_finish` routes through the browser WebAuthn API. When a password
sign-in returns the push challenge, the page shows the transaction number and can
complete that same-browser challenge after device approval. When elevation reports
that TOTP step-up is required, the page can complete the fixed
`/api/v1/:realm/auth/totp/authenticate` route with the user id returned by password
sign-in. After any successful sign-in, the page retries
`POST /admin/api/v1/:realm/elevation` with the browser-session cookie and
`x-qid-admin-reason: admin-overview`; a session that does not meet the configured
admin assurance still fails elevation with the server's step-up message. On success,
the page calls `GET /admin/api/v1/:realm/overview` with the returned
`admin_session_id`. Server data is rendered as text only.

Passkey origin verification remains strict: the browser origin for the passkey
page must exactly match the realm's `passkeys.rp_origin`. The built-in page's
origin is the origin of qid's `server.public_base_url`, so passkey step-up on
`/admin/ui` works when those origins match; the local-development sample uses
`http://localhost:8080` for both. If a separate frontend keeps its own RP origin,
passkey ceremonies from `/admin/ui` at the qid origin will fail until the page is
served at that configured origin. Do not widen origin checks to cover both pages.

`GET /admin/api/v1/:realm/overview` is read-only. It validates the admin elevation and
realm binding, then returns `realm_id` with each available section governed by the same
read permission as its corresponding admin surface: `issuer` (`null` when absent)
requires `RealmAdmin` (`realm.admin`), `users` is an exact count requiring
`DirectoryAdmin` (`directory.admin`), and `clients` is an exact count requiring
`TenantAdmin` (`tenant.owner`, `realm.admin`, or `app.admin`). `audit_total` and `recent_audit_events`
(at most the 10 most recent events) require `AuditRead` (`auditor` or `security.admin`).
Fields for permissions the caller lacks are omitted; their absence is not a zero count.
A valid elevated caller with none of these permissions is unauthorized. No reason
header is required for this read.

### Routes

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/admin/api/v1/:realm/elevation` | Exchange a stored browser session for a bounded admin elevation. |
| `GET` | `/admin/ui` | Admin overview HTML page with browser sign-in/step-up controls (no data, no authentication required for the shell). |
| `GET` | `/admin/api/v1/:realm/overview` | Read-only realm summary. `issuer`, `users`, `clients`, and audit summary require `RealmAdmin`, `DirectoryAdmin`, `TenantAdmin`, and `AuditRead`, respectively; each section is omitted without its permission. |
| `POST` | `/admin/api/v1/breakglass/sessions/:session_id/revoke` | Revoke break-glass session. |
| `POST` | `/admin/api/v1/key-rotation/plan` | Admin key rotation planning. |
| `POST` | `/admin/api/v1/:realm/policy/simulate` | Simulate policy. |
| `GET, POST` | `/admin/api/v1/realms` | List/create realms. |
| `GET, DELETE` | `/admin/api/v1/realms/:realm` | Get/delete realm. |
| `GET, POST` | `/admin/api/v1/:realm/users` | List/create users. A user id the deployment already holds is refused, and so is an email the realm already holds for another user. |
| `GET, PUT, DELETE` | `/admin/api/v1/:realm/users/:user_id` | Get/update/delete user. PUT updates only supplied `email`, `display_name` and `email_verified` values. Changing the exact address clears verification unless explicitly set. To attest `email_verified: true`, include the nonblank address in the same request. An address already held by another user in the realm is refused. |
| `PUT, DELETE` | `/admin/api/v1/:realm/users/:user_id/attestation` | Replace or revoke a CIAM proofing snapshot. |
| `GET` | `/admin/api/v1/:realm/sessions` | List sessions. |
| `POST` | `/admin/api/v1/:realm/sessions/:session_id/revoke` | Revoke session. |
| `GET` | `/admin/api/v1/:realm/token-families` | List token families. |
| `POST` | `/admin/api/v1/:realm/token-families/:family_id/revoke` | Revoke token family. |
| `GET` | `/admin/api/v1/:realm/pep-decisions` | List the most recent PEP decisions recorded for the realm in memory (newest 1000 per realm; lost on restart and not shared between processes). |
| `GET` | `/admin/api/v1/:realm/risk-events` | List the most recent risk evaluations recorded for the realm in memory (newest 1000 per realm; lost on restart and not shared between processes). |
| `GET, POST` | `/admin/api/v1/:realm/clients` | List/create clients. A client id the realm already holds is refused, and so is a client id another realm the deployment serves holds. Grant types outside the eight implemented by the token endpoint are refused. |
| `DELETE` | `/admin/api/v1/:realm/clients/:client_id` | Delete client. |
| `GET, POST` | `/admin/api/v1/:realm/service-accounts` | List/create service accounts. |
| `DELETE` | `/admin/api/v1/:realm/service-accounts/:sa_id` | Delete service account. |
| `GET, POST` | `/admin/api/v1/:realm/aauth/enrollments` | List/create AAuth agent enrollments. `GET` requires `issuer` (`user_id` optional: per-user otherwise issuer-wide in `(user_id, agent_id)` order); `POST` takes `{issuer, agent_id, user_id, public_jwk, expires_at?}` (default one year), binds the key to an existing realm user, and returns the public view without key material. Requires `security.admin`. |
| `POST` | `/admin/api/v1/:realm/aauth/enrollments/:agent_id/revoke` | Revoke an AAuth agent enrollment (`{issuer}`); unknown bindings are `404`. Requires `security.admin`. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/custom-domains` | List/create or update same-tenant domains. IDs are global; reuse by another tenant returns `409 Conflict` without changing the incumbent. |
| `DELETE` | `/admin/api/v1/tenants/:tenant/custom-domains/:domain_id` | Delete custom domain. |
| `POST` | `/admin/api/v1/tenants/:tenant/custom-domains/:domain_id/activate` | Activate custom domain. |
| `POST` | `/admin/api/v1/tenants/:tenant/custom-domains/:domain_id/renew-certificate` | Renew custom domain certificate. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/app-catalog` | List/create app catalog entries. IDs are globally unique; duplicate POST IDs return `409 Conflict` without replacing the incumbent. |
| `DELETE` | `/admin/api/v1/tenants/:tenant/app-catalog/:entry_id` | Delete app catalog entry. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/ciam-brands` | List/create or update same-tenant CIAM brands. IDs are global; reuse by another tenant returns `409 Conflict` without changing the incumbent. |
| `DELETE` | `/admin/api/v1/tenants/:tenant/ciam-brands/:brand_id` | Delete CIAM brand. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/marketplace-connectors` | List/create marketplace connectors; duplicate connector IDs return `409 Conflict`. |
| `DELETE` | `/admin/api/v1/tenants/:tenant/marketplace-connectors/:connector_id` | Delete marketplace connector. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/usage-billing-events` | List/create usage billing events; duplicate IDs return `409 Conflict`, and idempotency keys are tenant-scoped. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/compliance-evidence-packs` | List/create compliance evidence packs; duplicate pack IDs return `409 Conflict`. |
| `GET, POST` | `/admin/api/v1/tenants/:tenant/delegated-admins` | List/create or update active same-tenant delegated admins. IDs are global; reuse by another tenant or after revocation returns `409 Conflict` without changing the incumbent. Revocation is terminal per ID; regrant requires a fresh ID. |
| `POST` | `/admin/api/v1/tenants/:tenant/delegated-admins/:admin_id/revoke` | Revoke delegated admin. |
| `GET` | `/admin/api/v1/audit/export` | Export global audit. |
| `GET` | `/admin/api/v1/:realm/audit/export` | Export realm audit. |
| `GET` | `/admin/api/v1/audit/verify` | Verify global audit chain. |
| `GET` | `/admin/api/v1/:realm/audit/verify` | Verify realm audit chain. |
| `GET, PUT` | `/admin/api/v1/audit/retention` | Get/update global retention. |
| `GET` | `/admin/api/v1/audit/retention/plan` | Plan global retention. |
| `GET, PUT` | `/admin/api/v1/:realm/audit/retention` | Get/update realm retention. |
| `GET` | `/admin/api/v1/:realm/audit/retention/plan` | Plan realm retention. |
| `GET` | `/admin/api/v1/audit` | List global audit events. |
| `GET` | `/admin/api/v1/:realm/audit` | List realm audit events. |

### CIAM proofing snapshots

The administrator must verify the evidence externally, bind it to the exact
account in the path realm, and confirm every submitted value together at the
moment of submission. qid does not check evidence or monitor its revocation.
Do not copy editable profile fields or put proofed values in the audit reason.

Example realm settings:

```yaml
protocols:
  ciam:
    identity_proofing: true
    attestation:
      trusted_admin_ids: [proofing-admin]
      allowed_frameworks: [local]
      allowed_claims: [given_name, family_name]
```

Lists default to empty and match exactly, without wildcards. Entries must be
unique, nonblank, unpadded and free of control characters; `time` is reserved
as a claim name. Both methods require an elevated directory administrator in
scope under the usual mutation policy, with the **admin ID** (not subject)
explicitly trusted. Neither method can target the elevation's source user.

PUT requires `identity_proofing: true` and an `application/json` object like:

```json
{"trust_framework":"local","expires_at_epoch_seconds":1893456000,"claims":{"given_name":"Example"}}
```

All three fields are required; unknown fields and duplicate keys are rejected.
Use an allowed framework and only allowed string claims, or `"claims": {}` for
proofing alone. qid stamps verification with server time. Choose an exclusive
future expiry in Unix seconds within the evidence validity period. PUT replaces
the entire snapshot; it never merges claims. DELETE without a body revokes it,
even when proofing is disabled or the snapshot is already absent. Revoke promptly
if evidence becomes invalid; changing policy does not erase stored snapshots.
Both operations commit with a user audit event and return `204` without proofed
values. There is no admin readback, and importing a snapshot by itself
discloses nothing: no OIDC discovery advertises it and no relying party
receives it. Selected claims from an imported snapshot can reach a relying
party only under the opt-in release conditions in
[OIDC verified claims requests](#oidc-verified-claims-requests); import alone
never satisfies them.

### OIDC verified claims requests

To retain server-side request selectors, set `protocols.ciam.consent: true`
and `protocols.ciam.attestation.release_client_ids: [example-rp]` alongside
proofing and nonempty framework and claim lists above. This list defaults to
empty and matches registered OAuth `client_id` values exactly in this realm;
CIMD clients are excluded. Enable OIDC and its authorization code flow. The
client must explicitly request `openid`; a default scope does not count.

The merged `claims` document (direct, pushed or signed) must be duplicate-free
JSON. `id_token.verified_claims` and `userinfo.verified_claims` each require
exactly two objects: `verification` and `claims`. Only named, allowed claims
are retained; `{}` asks for proofing alone. Leaves accept `null` or `{}`;
strings, including `verification.trust_framework`, also accept a string `value`
or an array of strings `values`. `verification.time` supports `max_age` in
whole nonnegative seconds. Unsupported verification constraints suppress that
destination, while unsupported individual claims are omitted.

The authorization code carries separate selectors. Only the UserInfo selector
can continue to the token family, subject to current policy at redemption.
This is not consent and does not enable discovery or disclosure of verified data.

The profile releases `verified_claims` in the ID Token and at UserInfo only
when every condition in this section holds: the realm profile is opted in and
configured for release to that client, the client explicitly requested
`openid` with well-formed selectors, and at release time the attestation,
policy and consent are all current. Import alone never releases anything.
Each release rechecks the current policy, a current attestation, and active exact
consent grants (`verified_claims`, optional `verified_claims.time`, and
`verified_claims.<name>` per requested claim). Revocation, withdrawal, or expiry
omits silently from both surfaces. UserInfo uses the refresh family bound to the
presented access token and requires `openid` in both the family and the presented
scope; a refreshed access token keeps the family binding, while narrowed refresh
scopes without `openid` release nothing. Discovery advertises
`trust_frameworks_supported` and `claims_in_verified_claims_supported` only when
the realm profile is configured for release.

The OpenID ASC draft mechanisms (Transformed Claims and Selective Abort/Omit)
are not offered: `::` aliases never transform values and `_asc` rule groups
are ignored, so requests keep OpenID Connect for Identity Assurance 1.0
Errata Set 1 semantics. Support is revisited
when the draft settles its consent semantics for predefined results.

## PEP, AuthZEN, Captive Portal

AuthZEN-style evaluation is the generic subject/resource/action access surface. Each endpoint accepts only its own request type: the singular endpoint serves one evaluation, and the plural endpoint serves the §7 boxcar, where an `evaluations` array is required and top-level subject/action/resource/context are defaults each item overrides whole; a body of the other shape returns `400`. The PEP decision API is the richer low-latency PDP surface for proxies, gateways, service meshes, resource servers, and qpx-like edges that need decision metadata and qid-owned obligations.

qid only authenticates the PEP through credential-bound registration. Request body fields are verified against that registration and policy; they are not trusted identity by themselves. qid maps `subject.properties.groups`, `subject.properties.roles`, `subject.properties.entitlements`, `subject.properties.posture`, and `context.posture` to policy lists. Any supplied value must be an array of strings; malformed values return `400` on single evaluation and per-item errors in the boxcar. Omitted lists are treated as empty. qid response semantics remain qid-owned. A PEP maps the response to its own enforceable effect schema and must validate capabilities fail-closed before enforcement.

Repeating the same evaluation inputs with freshly authenticated requests returns the same decision while the realm's policy and relationship state are unchanged; after a policy or relationship change, the response reflects the current state. A byte-for-byte HTTP retry that reuses an already consumed PEP credential is different; registration-token replay protection remains enabled by default and rejects the reused token with `401`. `X-Request-ID` correlates a request with its response and is not an idempotency key.

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | configurable `authzen_evaluation`, default `/access/v1/evaluation` | AuthZEN §7.1 single evaluation; a non-empty `evaluations` array is rejected (`400`) because the boxcar belongs to the plural endpoint (an empty one is ignored). Returns `{decision, context}`; requires `Content-Type: application/json` and echoes a single header-safe `X-Request-ID` unchanged. |
| `POST` | configurable `authzen_evaluations`, default `/access/v1/evaluations` (boxcar limit `authzen_evaluations_max`, default `100`) | AuthZEN §7.2 `evaluations` boxcar endpoint per §10.1 Table 1: an absent or empty `evaluations` array is the §7.1 single request and returns the single `{decision, context}` decision; otherwise it evaluates the non-empty boxcar (`execute_all` default, `deny_on_first_deny`, `permit_on_first_permit`) and returns `{evaluations:[...]}` with no top-level `decision` and per-item `context.error` on item failures (malformed item shapes are per-item payload errors; envelope and count failures stay request errors). |
| `POST` | configurable `authzen_search_subject`, default `/access/v1/search/subject` | §8 subject search: `subject` carries `{type}` only (an `id` is rejected), action/resource/context complete as in evaluation plus optional `page: {limit, token}` per §8.2 (both optional; zero limit returns 400); returns `{results:[{type, id}]}` with identifiers evaluated and returned under the requested type. `user` searches realm user IDs and nonblank emails; `service_account` searches realm service-account IDs and nonblank OAuth client IDs. Any other type names no qid subject inventory and returns empty rather than relabeling another kind's identifiers. Each of the two branches for the requested type fetches at most `scan_max + 1` distinct identifiers strictly after the last evaluated identifier. The merged list is byte-sorted, deduplicated and capped at `scan_max + 1` (one continuation probe), with early exit (`authzen_search_max`, default `100`, caps the page size; each request evaluates at most `authzen_search_scan_max`, default `1000`, candidates; response `page: {next_token, count}` when requested or candidates remain — sparse permits can yield short or empty pages; repeat the query unchanged with `page.token` set to `next_token` until it is empty). |
| `POST` | configurable `authzen_search_resource`, default `/access/v1/search/resource` | §8 resource search: `resource` carries `{type}` only (an `id` is rejected), subject/action/context complete as in evaluation plus optional `page: {limit, token}`; returns `{results:[{type, id}]}` with the permitted identifiers declared under `protocols.oauth.authzen_resource_types` for the requested nonempty type, evaluated and returned under that type, sorted and streamed like subject search. A requested type with no mapping returns empty, except the canonical `resource_server` type, which with no mapping entry enumerates the realm's configured OAuth resource servers (audiences plus resource indicators) as before; an explicit `resource_server` mapping entry overrides that fallback. |
| `POST` | configurable `authzen_search_action`, default `/access/v1/search/action` | §8 action search: the `action` field is omitted (a present one is rejected), subject/resource/context complete as in evaluation plus optional `page: {limit, token}`; returns `{results:[{name}]}` with the permitted action names from the realm's active policy bundle, sorted and streamed like subject search (names only, no types). |
| `GET` | configurable `well_known_authzen_configuration`, default `/.well-known/authzen-configuration` (well-known path with the identifier's path inserted, e.g. `/.well-known/authzen-configuration/tenant` for identifier `https://example.com/tenant`; empty/root well-known bases are rejected) | §9 PDP metadata (public, no auth): `{policy_decision_point, access_evaluation_endpoint, access_evaluations_endpoint, search_subject_endpoint, search_resource_endpoint, search_action_endpoint}` with `policy_decision_point` identical to the configured `server.public_base_url` plus the configured AuthZEN paths. |
| `POST` | configurable `pep_decision`, default `/pep/decision/v1/evaluate` | Generic PEP decision API. |
| `POST` | configurable `assertion`, default `/pep/:realm/assertion` | Issue short-lived PEP assertion. |
| `POST` | `/api/v1/:realm/captive-portal/bind` | Bind captive portal session. |
| `POST` | `/api/v1/:realm/captive-portal/unbind` | Unbind captive portal session. |
| `GET` | `/api/v1/:realm/captive-portal/lookup` | Lookup captive portal binding. |

For a PEP assertion, send `application/json` with `edge` (the registration
name) and exactly one of `session` or `access_token`. Do not send query
parameters. An access token must target the registration audience and have
`qid_pep_assertion` or `qid_identity` scope. For DPoP, bind the proof to
`POST` and the public URL of the configured assertion route for that realm.
The non-cacheable response carries `assertion` and `expires_at` (Unix seconds).

The authenticated CAPPORT binding routes are mounted only when at least
one realm enables `network_aaa.capport` (default `false`), and each control
handler rejects realms without the flag. qidd does not serve the RFC 8908
status API: the enforcement point must publish that endpoint from its observed
per-client network-access state. A qid session or binding alone does not prove
that the network has admitted a client.

CAPPORT control requires a bearer token for a registered adapter with the
`captive_portal` capability. Bind accepts JSON `src_ip` (IPv4 or IPv6),
`session_id`, optional `device_id` and optional positive `ttl_seconds`.
Lookup takes `src_ip` as a query parameter. A `bound` response's `expires_at`
is an exclusive upper bound, never later than the session's idle or absolute
deadline. Renewal does not extend an existing binding. Lookup checks the
current session and returns `not_bound` after logout or expiry. Do not cache
these responses or treat a failed lookup as authorization. Unbind accepts
JSON `src_ip`; supplying `session_id` also selects **all** addresses for that
session in the realm instead of just the given IP.

CAPPORT bind/unbind/lookup state is process-local and not shared across qidd
instances. A restart drops bindings, and a lookup routed to another instance can
report `not_bound`; use one qidd instance while CAPPORT binding is enabled.
The enforcement point serves RFC 8908 independently and reports its own live
network-access state.

## SCIM

SCIM base path defaults to `/scim/v2` and can be configured per realm.

User, Group, Device, and EventSubscription representations carry the canonical
resource path in `meta.location` when `meta` is returned, including in lists and
Bulk response bodies, where it matches the operation's `location`.
Single-resource responses use the same path in
`Content-Location`, and direct creates (`201 Created`) also set `Location`
([RFC 7643 §3.1](https://www.rfc-editor.org/rfc/rfc7643.html#section-3.1),
[RFC 7644 §3.3](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.3)). The path
uses the request's SCIM mount and percent-encodes the ID as one segment. It does
not include query parameters or an origin inferred from headers.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `<base>/ServiceProviderConfig` | SCIM service provider config. |
| `GET` | `<base>/Schemas` | List schema definitions for the authenticated realm. |
| `GET` | `<base>/Schemas/:id` | Get one schema by its advertised URI. |
| `GET` | `<base>/ResourceTypes` | List resource type definitions for the authenticated realm. |
| `GET` | `<base>/ResourceTypes/:id` | Get one resource type by its advertised ID, such as `User`. |
| `POST` | `<base>/.search` | Cross-resource SearchRequest (documented subset below). |
| `GET, POST` | `<base>/Users` | List/create users. |
| `POST` | `<base>/Users/.search` | List users with a JSON SearchRequest. |
| `GET, PUT, PATCH, DELETE` | `<base>/Users/:id` | User resource. |
| `GET, POST` | `<base>/Groups` | List/create groups. |
| `POST` | `<base>/Groups/.search` | List groups with a JSON SearchRequest. |
| `GET, PUT, PATCH, DELETE` | `<base>/Groups/:id` | Group resource. |
| `POST` | `<base>/Bulk` | Bulk operation. |
| `GET, POST` | `<base>/Devices` | SCIM Device resource. |
| `POST` | `<base>/Devices/.search` | List Devices with a JSON SearchRequest. |
| `GET, PUT, PATCH, DELETE` | `<base>/Devices/:id` | Device resource. |
| `GET, POST` | `<base>/EventSubscriptions` | qid-defined SCIM EventSubscriptions. |
| `POST` | `<base>/EventSubscriptions/.search` | List EventSubscriptions with a JSON SearchRequest. |
| `GET, PUT, PATCH, DELETE` | `<base>/EventSubscriptions/:id` | EventSubscription resource. |

Cross-resource search is a deliberately documented subset, not full SCIM or any
draft-profile conformance. `POST <base>/.search` returns a heterogeneous
`ListResponse` of User, Group, Device, and EventSubscription resources from one
realm. It reuses the SearchRequest `schemas`/body validation of the
resource-scoped `/.search` endpoints: the body must be a JSON object whose
`schemas` array contains exactly
`urn:ietf:params:scim:api:messages:2.0:SearchRequest` (RFC 2141 §5 lexical
comparison); unknown body fields and wrong field types return HTTP 400 with a
SCIM Error. `realm` remains a URL query parameter with the authenticated realm
(`ScimRequestContext`) taking precedence; `cursor` may be a URL query parameter
or a JSON `cursor` in the body, and mismatched values return HTTP 400.

Supported subset:

- `filter` is optional. Use `eq` on `id`, `externalId`, or `meta.resourceType`.
  A type comparison may also be joined with one ID or external ID comparison
  using `and` in either order, e.g. `meta.resourceType eq "Group" and externalId eq "team-1"`.
  Paths and operators are case-insensitive; values are quoted, case-exact strings.
  Both predicates apply before counting and paging. The same ID in different
  types remains distinct; an external ID may match multiple Users, Groups, or
  Devices. Resources without `externalId`, including EventSubscriptions, do not
  match external ID filters. The type value must
  be one canonical `meta.resourceType` (`User`, `Group`, `Device`, or
  `EventSubscription`, case-sensitive); any other quoted string matches nothing.
  Unsupported or malformed filters return HTTP 400 with `scimType: invalidFilter`.
- `sortBy` is absent (default type-then-ID order: User, Group, Device,
  EventSubscription with ascending ID in each type) or exactly `id`
  (case-insensitive) for global ID order. With `sortBy=id`, `sortOrder` accepts
  `ascending` (default) or `descending`, case-insensitively. Both directions
  break ties in the type order above and have distinct cursor scopes. Other
  fields or directions, stray `sortOrder`, or malformed sort keys return HTTP 400.
- Pagination uses the shared SCIM collection cursor contract described below.
  Root cursors bind the `Root` collection, the resolved realm, the raw filter,
  and normalized sort; cursors from other collections, realms, filters, or
  sorts do not replay.
- Resources render as their single-resource GETs with resource-specific
  `meta.location` values derived from the request mount (`<base>/Users/<id>`,
  `<base>/Groups/<id>`, `<base>/Devices/<id>`,
  `<base>/EventSubscriptions/<id>`), current `meta.version`, and advertised
  `schemas`. Realm scope follows `ScimRequestContext`: File/SQLite route tests
  exercise realm-scoped search; a qidd HTTP test verifies Bearer `scim.read`
  and token-realm isolation; a focused PostgreSQL storage test covers
  cross-resource paging, not qidd end-to-end over PostgreSQL.
- `attributes` and `excludedAttributes` are validated against the union of
  supported paths and applied per type with no over-return; `id` and `schemas`
  are always kept. Users and Groups reuse the existing projection behavior.
  Devices support `active`, `externalId`, `displayName`, `mudUrl`, `meta`, the
  whole `https://github.com/t-koba/qid/scim/schemas/DeviceMetadata` extension,
  qualified `DeviceMetadata` fields (`manufacturer`, `model`, `os`,
  `osVersion`, `lastSeen`), and the core Device schema URI forms. Event
  subscriptions support `callback`, `eventTypes`, `enabled`, `createdAt`,
  `meta`, and whole/qualified schema forms. Unknown attribute paths return HTTP
  400.

EventSubscription uses the qid-defined schema URI
`https://github.com/t-koba/qid/scim/schemas/EventSubscription`, advertised by
`/Schemas` and `/ResourceTypes`. It is not an RFC 9967 resource schema: RFC 9967
defines SCIM Security Event Tokens and asynchronous request capabilities.

Groups accept optional string `externalId` on create, Bulk create, PUT and PATCH add/replace/remove, return it when assigned, and include it in ETags. PUT omission clears it. Group lists support realm-scoped [filters](#list-filtering), including `externalId eq`, `displayName eq`, and `members.value` comparisons. `externalId` is not unique; outbound lookup rejects ambiguous matches rather than falling back to a name. qid-to-qid group sync uses the source group ID as the target externalId, so repeat syncs reconcile the same target group. Legacy groups without it remain valid.

SCIM routes require a bearer token. Reads require `scim` or `scim.read`; writes
require `scim` or `scim.write`. The `/.search` endpoints (cross-resource and
all four collections) are read-only POST operations and require the read scope. A valid token denied by
these scope checks gets HTTP 403 with `WWW-Authenticate: Bearer realm="qid",
error="insufficient_scope"`. If the token has only the opposite SCIM scope,
the challenge adds `scope="scim.read"` or `scope="scim.write"` for the attempted
operation. If the token has no SCIM scope, the challenge omits `scope`.
Authorization failures return a SCIM Error (RFC 7644 §3.12) with generic detail
and preserve the HTTP status and any `WWW-Authenticate` challenge from the
rejection. Missing and invalid tokens are not treated as scope denials.

Malformed query values that fail SCIM query deserialization return HTTP 400
with the standard SCIM Error JSON envelope; its detail is generic and does not
echo query text. POST, PUT, and PATCH requests require exactly one JSON
`Content-Type` (`application/json` or `application/*+json`). A missing or
unsupported media type returns HTTP 415; duplicate or invalid header fields
return HTTP 400. Both use the SCIM Error envelope. Invalid percent-encoded path
parameters also return a generic HTTP 400 SCIM Error rather than Axum's
plain-text rejection.
Missing or realm-hidden resources return HTTP 404 with a generic SCIM Error
detail that does not echo the requested identifier. Storage and internal errors
from direct-resource lookups, User/Group writes, and collection reads return SCIM
Error JSON with HTTP 503 or 500 and a generic detail, without exposing backend
messages.
Direct User, Group, Device, and EventSubscription POST identity conflicts return
HTTP 409 with a SCIM Error and `scimType: uniqueness`; their detail does not echo
resource identifiers.

SCIM JSON bodies, including discovery responses and SCIM Errors, default to
`Content-Type: application/scim+json` (RFC 7644 §3.8). To receive
`application/json`, request it in `Accept`. Both types support HTTP quality
values and media ranges (`application/*` and `*/*`). The most specific matching
range determines each type's quality; ties favor the more specific match, then
`application/scim+json`. These responses include `Vary: Accept`. Authorization
runs first: if `Accept` is absent or neither representation is acceptable, an
authorization failure keeps its status and uses `application/scim+json`. Once
authorized, a request for which neither representation is acceptable gets HTTP
406 with a SCIM Error in `application/scim+json`. Successful bodyless deletes
are unaffected. A request without an Authorization header or using a non-Bearer scheme receives a
401 challenge `Bearer realm="qid"` without an OAuth error code; invalid tokens and insufficient
scopes retain their `invalid_token` and `insufficient_scope` challenge details.

Discovery lookups return the same object as the corresponding collection entry.
Use the schema URI exactly as advertised, encoded as one path segment (for
example, `/` as `%2F`; encode any literal `%` in the URI as `%25`). An unknown
ID or a schema not advertised in the authenticated realm returns a SCIM 404.

The `schemas` values in PatchOp, BulkRequest, and SearchRequest are compared
with their standard message URNs using RFC 2141 §5 lexical equivalence. The
leading `urn:` token, namespace identifier (`ietf`), and hex digits in percent
escapes are ASCII case-insensitive. Escapes are not decoded, and all other
namespace-specific bytes must match exactly. Standard SCIM response schemas use
canonical URNs; qid-defined resources use the URI advertised for their schema.

### Bulk limits

`POST <base>/Bulk` accepts up to the authenticated realm's advertised
`bulk.maxOperations` and `bulk.maxPayloadSize` from `ServiceProviderConfig`.
The [realm settings](configuration.md#scim-bulk-limits) default to 100 operations
and 1 MiB. The payload limit counts raw body bytes, including whitespace, even
for chunked requests. The server checks bytes before parsing JSON and checks the
operation count before executing any operation. Exceeding either limit rejects
the entire request with HTTP 413 and a SCIM Error naming the limit and its value.
A valid request includes an `Operations` array and a `schemas` array with one
entry matching `urn:ietf:params:scim:api:messages:2.0:BulkRequest`. Invalid JSON
(including duplicate JSON member names), unknown envelope fields, or invalid
request-wide fields return HTTP 400 with a single SCIM Error before any
operation executes. `failOnErrors`, when supplied, must be a non-negative
integer.

An accepted request returns HTTP 200 with a BulkResponse. Malformed operation
entries or fields produce a per-operation `400` status and SCIM Error in
`response`. POST operations require unique, nonblank `bulkId` values; POST,
PUT, and PATCH require object-valued `data`. Duplicate POST IDs are ambiguous:
none of those operations publishes an alias. Independent operations continue in
request order unless `failOnErrors` stops execution after that many errors.
The default is `0` (no limit), and reaching the limit does not undo committed
operations. Backend storage and internal failures keep their per-operation HTTP
status and use a generic SCIM Error detail rather than exposing backend messages.

`bulkId` references are scoped to the same request and realm. Dependencies can
bring a create forward; cycles among Group members or Enterprise User managers
are created together or not at all. Failed cycles publish no aliases and
return no successful creates. Results are returned in request order. Bulk
resource operations cover Users, Groups, Devices and EventSubscriptions. A
Group member's `type` constrains which create alias it resolves (`User`,
`Group` or `Device`); an untyped member resolves any created resource. Devices
and EventSubscriptions reference no other resource, so they are created one at
a time in dependency order and never join a cycle. PUT, PATCH and DELETE
address them by ID or by a same-request `bulkId` alias in the path, and a
supplied `version` is rechecked under the store lock.

### User extensions and write validation

On User POST and PUT, qid keeps at most one primary email: if the supplied or
preserved `emails` array contains multiple `primary:true` entries, the last in
array order remains primary and the others are set to `primary:false`. Arrays
with zero or one primary entry retain their other values. Bulk User create and
PUT use the same rule; qid assigns no primary when none is marked.
For nested `name` and `emails` values on User POST, PUT, PATCH, and Bulk writes,
subattribute names are case-insensitive and accepted keys are stored and
returned using their canonical schema spelling. Unsupported names, duplicate
case-insensitive aliases, and values of the wrong type are rejected.

`/Schemas` and the User entry in `/ResourceTypes` include Enterprise User and
any [custom User extensions configured for the authenticated realm](configuration.md#scim-custom-user-schemas).
Send each custom extension as an object under its schema URN. Standalone schema
IDs in resource `schemas` arrays, extension object keys, and `/Schemas/{id}`
lookups use RFC 2141 §5 lexical equivalence (RFC 7643 §10.2.1). The scheme and
namespace identifier are ASCII case-insensitive. The namespace-specific string
is case-sensitive except for hex digits in percent escapes, which are not
decoded for comparison. For example, `URN:EXAMPLE:Profile%2fUnit` matches
`urn:example:Profile%2FUnit`, but `urn:example:profile%2FUnit` does not. Custom
and Enterprise User extension objects reject duplicate equivalent keys. qid
returns each custom schema ID in its configured spelling.

Writes, projection, and filter lookups use the schema's configured
[`storage_key`](configuration.md#scim-custom-user-schemas), or its
ASCII-lowercased URN by default. The key is not a wire ID or path alias.
Legacy values are returned and matched by filters only under the schema
configured to use their stored key. Changing a schema's configured ID spelling
changes its default key; set the existing effective key explicitly with
`storage_key` to keep stored values visible. Removing a schema does not change
another schema's key. Changing an effective key or reassigning a key that still
holds data requires a reviewed data migration.

A multi-valued attribute takes an array of its configured type; other attributes
take a single value. POST, PUT, PATCH and their Bulk equivalents reject undeclared schema IDs,
unknown extension attributes, and invalid writable values with HTTP 400. POST
and PUT ignore client-supplied `readOnly` values; PUT preserves any stored
`readOnly` values. Each extension included in POST or PUT (as an object or in
`schemas`) must supply its required attributes, even if PUT would otherwise
preserve a stored value. PUT preserves entirely omitted extensions and omitted
optional attributes. Clients cannot change an assigned `immutable` value.

Direct User and Group creates (POST), PUT and PATCH accept the same URL
`attributes` or `excludedAttributes` selection as item GET (RFC 7644 §3.9).
Invalid selection returns HTTP 400 before mutation. Selection affects only the
response body, not the write, ETag or location headers. By default, writes
return `returned:request` attributes supplied in the body. `attributes` selects
instead, including stored request-only values; `excludedAttributes` subtracts
from the default response. `always` remains visible and `never` stays hidden.
Bulk operations do not accept this selection.

An opaque resource version covers all stored custom values, so even a change
to a non-returned value invalidates an earlier ETag. Directory and HR
updates preserve client-owned custom attributes.

User and Group PATCH bodies require a JSON object with a non-empty `Operations`
array. The only other accepted member is an optional `schemas` array; each
entry must match `urn:ietf:params:scim:api:messages:2.0:PatchOp`. Each operation
must be an object containing only `op`, `path`, and `value`. These envelope and
operation member names match case-insensitively, with case-insensitive
duplicates rejected.
Unknown fields, malformed schema metadata, missing or empty operations, and
non-object operation entries return HTTP 400 without mutation. Bulk PATCH uses
the same data validation and path comparison.

Every facet of a fully qualified attribute path, including the schema URN
prefix, is ASCII case-insensitive in PATCH, filters, and attribute projection
(RFC 7644 §§3.5.2, 3.10). A bare schema URN used as a PATCH path instead follows
the standalone ID rule above. Configured custom schema IDs are unique
case-insensitively, so a qualified attribute path resolves to at most one
extension.

PATCH supports `add`, `replace`, and `remove` on an extension URN or a qualified
extension attribute path. Supported User and Group core targets also accept the
matching core-schema qualifier, including filtered paths such as
`urn:ietf:params:scim:schemas:core:2.0:User:emails[value eq "a@example.test"].type`
and `urn:ietf:params:scim:schemas:core:2.0:Group:members[value eq "u1"].type`;
a qualifier for the other resource remains invalid. For Users and Groups, every
`add` and `replace` operation requires a `value` member; omission returns HTTP
400 without mutation, while an explicit JSON `null` is still validated as
supplied. An `add` appends to an existing multi-valued attribute; `replace` on
an explicit whole custom extension clears omitted configured attributes. PATCH
rejects explicit writes or removals of `readOnly` attributes. Neither replacement
nor removal of a whole extension can clear a stored `readOnly` or assigned
`immutable` value. Pathless `add` or `replace`
accepts a single object containing any combination of supported core User
attributes, the Enterprise User extension, and configured custom extensions.
Omitted Enterprise and custom extension attributes are preserved even on
pathless `replace`. Replacing the whole `name` object or Enterprise extension
also updates only supplied subattributes and preserves omitted ones, whether the
whole complex attribute is named explicitly or included in a pathless value.
Explicit whole custom-extension replacement still clears omitted configured
attributes.

Direct and Bulk User PATCH accept `name.formatted`, `name.familyName`,
`name.givenName`, `name.middleName`, `name.honorificPrefix`, and
`name.honorificSuffix`. These paths also accept the core User prefix, for example
`urn:ietf:params:scim:schemas:core:2.0:User:name.givenName`. Both spellings match
case-insensitively. `add` and `replace` require a JSON string and set only the
named subattribute. `remove` deletes only that subattribute and succeeds if it
is already absent. An otherwise unchanged PATCH retains its version; realm
checks and write preconditions still apply.

PATCH `emails` add/replace uses the same last-primary rule: when an
operation supplies a `primary:true` entry, the last such entry in array order
remains primary and every other email is set to `primary:false`; an operation
with no `primary:true` does not trigger that normalization. The PATCH is atomic,
and required attributes are checked on the final result.

### Enterprise User manager

The Enterprise User extension's optional `manager` is a single object with
optional `value` (the manager User's ID, case-sensitive per RFC 7643 erratum
8472), `$ref` (a URI reference to that User), and `displayName` (a read-only
string). Manager and subattribute names are
case-insensitive on input and use canonical spelling in storage and responses.
Send the nested object on POST and PUT; client-supplied `displayName` is ignored
and PUT retains any stored display name. `$ref` is validated as a URI reference,
not dereferenced.

PATCH accepts `enterprise.manager`, `enterprise.manager.value`, and
`enterprise.manager.$ref`, with case-insensitive path matching. Replace the
`enterprise.` prefix with the full Enterprise User URN followed by `:` to use
a qualified path. PATCH `add` and `replace` of the manager object
update only the supplied subattributes. Attempts to set or remove
`manager.displayName`, including removing a parent that contains it, return
HTTP 400 with `scimType: mutability` and leave the resource unchanged. In Bulk,
`bulkId` works in the manager object's `value` and `$ref` fields as well as in
PATCH operations targeting those subattributes. Responses fold legacy dotted
keys into `manager` without duplicates, preferring explicitly stored nested
values. Subsequent writes store the canonical nested object.

### PATCH value paths

Direct PATCH and Bulk PATCH accept one simple `eq` selector in these paths:

- **Users:** `emails[type eq "work"]` selects email records, and
  `emails[type eq "work"].display` selects a subattribute of those records.
  Supported selector fields and suffixes are `value`, `display`, `type`, and
  `primary`. The first three are quoted JSON strings; `primary` is a JSON
  boolean (`true` or `false`, unquoted).
  - Filtered `add` requires a suffix and exactly one existing email record.
    It inserts a missing subattribute or overwrites its current value. It never
    creates an email record from the selector. Setting `primary` to `true`
    sets all other emails to `primary:false`. Unfiltered `add` to `emails`
    still appends email records.
  - `remove` deletes all matching records or the named subattribute from each.
    `replace` takes one email object for a whole-record path, or a typed value
    for a suffixed path, and applies to all matches. If a replacement sets
    `primary` to `true`, only the last matching record in array order remains
    primary.
- **Groups:** `members[value eq "user-id"]` selects by a quoted JSON string.
  Member objects have a string `value` and an optional string `type` (`User`,
  `Group`, or RFC 9944 `Device`). Device type values are accepted case-insensitively
  and returned as `Device`; User and Group values retain their existing behavior.
  Device membership is stored as a Group member reference; QID does not expose
  the optional read-only Device `groups` reverse link. Member keys on writes
  are case-insensitive and stored with canonical spellings. Unknown keys,
  duplicate case-insensitive aliases, and
  non-string values are rejected.
  - Filtered `add` and `replace` support `members[value eq "user-id"].type`.
    Both set or overwrite `type` with `User`, `Group`, or `Device` (case-insensitive)
    without adding members. `add` requires exactly one matching member;
    `replace` updates every matching member.
  - Filtered `remove` accepts selectors on `value` or `type`. With no suffix,
    it removes every matching member record. With `.type`, it removes only
    that property from each match, leaving members without a `type` unchanged.
    With `.value`, it returns `mutability` if any member matches, and succeeds
    without changes otherwise. Unsupported suffixes and malformed value paths
    return `invalidPath`.
  - Filtered `add` and `replace` reject whole-record paths, unsupported suffixes,
    and selectors on fields other than `value` with `invalidPath`. `members.value`
    is immutable: filtered `add` to `.value` returns `mutability`, and filtered
    `replace` with a supplied value returns `mutability` for a match or `noTarget`
    otherwise. To change a member's `value`, remove the selected whole member
    and add the replacement with collection-level `add` in the same PATCH.

For these string selectors, qid uses Unicode canonical caseless matching (full
Unicode default case folding with canonical normalization). For example, `ΟΣ`
matches `οσ`, and `Maße` matches `MASSE`.

With no match, filtered `remove` on supported email or Group paths succeeds
without changing the resource. If the complete PATCH leaves the stored resource
unchanged, it still checks the realm and any write precondition, returns the
same resource version without a storage write, and emits no `ScimProvisioned`
event. A later operation in the same PATCH can still change the resource.
With a supplied `value` and no match, filtered `replace` on supported User or
Group paths and filtered `add` on supported User or Group paths return
`scimType: "noTarget"`. Filtered `add` returns `invalidPath` for multiple matches
or malformed or unsupported paths (including whole-record paths and compound
filters). For filtered `add` and Group member-type `replace`, qid checks the
path before requiring `value`. A missing `value` on a supported path or an
invalid value for a matching target returns `invalidValue` for these operations.
These SCIM errors have HTTP status `400` (Bulk operation status `400`).
Operations within one PATCH run in order; if any fails, none are applied. This
is qid's supported subset. qid does not claim that RFC 7644 mandates its matching
algorithm or that it fully conforms to RFC 7644 or the SCIM Interoperability
Profile.

### List sorting

Users and Groups support `sortBy=id` and `sortBy=externalId`. Users also support
`sortBy=userName` and Groups `sortBy=displayName`. Pass `sortBy` and `sortOrder` as
query parameters on `GET <base>/Users` or `GET <base>/Groups`, or as JSON strings
in the body of the corresponding `POST <base>/Users/.search` or
`POST <base>/Groups/.search`. `sortOrder` accepts `ascending` (the default) or
`descending`. Field and order values are case-insensitive. Matching core-schema-
qualified fields, such as `urn:ietf:params:scim:schemas:core:2.0:User:userName`,
are also accepted; wrong-resource qualifiers are rejected, and bare and
qualified spellings share cursor scope.

`userName` and `displayName` sort in Unicode alphabetic order without locale
tailoring, ignoring case but not accents. `externalId` is case-exact and sorts
by Unicode code point (equivalently, by raw UTF-8 bytes), without case folding
or normalization. Unassigned `externalId` values sort last ascending and first
descending; a stored empty string sorts as a value, not as missing. Equal keys use
ascending resource ID in both directions. Sorting applies after filtering and
before pagination, independently of which attributes are returned. Omitting
both parameters gives the same raw UTF-8 byte order and cursor scope as
`sortBy=id` ascending. Descending ID order has a separate cursor scope. Sorting does not change write
uniqueness, filtering, account lookup, or authentication.

Both collections return HTTP 400 for unsupported sort fields, malformed or
duplicate sort parameters, or `sortOrder` without `sortBy`.
`ServiceProviderConfig` advertises sorting for these subsets.

### List filtering

The Users and Groups collections accept the same filters on `GET <base>/Users`,
`GET <base>/Groups`, and the corresponding `POST <base>/Users/.search` and
`POST <base>/Groups/.search` endpoints. On GET, URL-encode the `filter` query
parameter. On POST, send a JSON object, for example:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
  "filter": "externalId pr",
  "attributes": ["userName"],
  "sortBy": "userName",
  "startIndex": 1,
  "count": 25
}
```

The `schemas` array must contain one entry matching this URN. The optional body
fields are `filter` (string), `cursor` (string, RFC 9865 §3), and `startIndex`
and `count` (non-negative integers). User and Group Search also accept
`attributes` and `excludedAttributes` (arrays of attribute-path strings), and
`sortBy` and `sortOrder` (strings) for the list sorting subset above.
For User Search, supported core attributes are `userName`, `externalId`,
`active`, `name`, `emails`, `schemas`, and `meta`; `id` and the required,
nonempty `schemas` array are always returned. `schemas` contains the core schema
and the schema URNs for extension objects present in the result. A whole
Enterprise User extension URN or a configured custom User extension URN or
qualified attribute path is also supported. `attributes` selects the named
fields plus `id`, `schemas`, and custom `returned:always` attributes instead of
the default set. `excludedAttributes` removes named fields except `id`,
`schemas`, and custom attributes with `returned:always`. `meta` follows
selection and can be excluded; `never` and `writeOnly` attributes are not
returned. Unknown attributes and unsupported subattribute paths return HTTP 400
rather than silently returning a different projection. Malformed bodies,
invalid schemas, wrong field types, unknown body fields, and query parameters
other than `realm` and `cursor` return HTTP 400. `realm` remains a query
parameter, with the authenticated realm taking precedence. `cursor` may be sent
as a URL query parameter (GET and POST) or as a JSON `cursor` in the
SearchRequest body (POST); when both are present they must be equal, otherwise
the request returns HTTP 400.

On User and Group item and collection GETs and Device and EventSubscription
collection GETs, use either `attributes` or `excludedAttributes`. Supplying
both query parameters returns a SCIM HTTP 400 error (RFC 7644 §3.9).

For `GET <base>/Users` and `GET <base>/Users/{id}`, `attributes` and
`excludedAttributes` are comma-separated query parameters, for example
`?attributes=userName,schemas,urn:example:Profile:department`. Parameter names
are case-insensitive; malformed structured keys and duplicate case-insensitive
aliases return HTTP 400. Supported paths
are the User top-level attributes `userName`, `externalId`, `active`, `name`,
`emails`, `schemas`, and `meta`, a whole Enterprise User extension URN, or a
configured custom User extension URN or qualified attribute path. `id` is
always returned; the required, nonempty `schemas` array contains the core
schema and the schema URNs for extension objects present in the result.
Explicit `attributes` selects only the named fields plus `id`, `schemas`, and
custom `returned:always` attributes. `excludedAttributes` removes named fields
except `id`, `schemas`, and custom `returned:always` attributes. `meta` follows
selection and may be excluded. Custom `returned:request` attributes are
included only when selected, and `never` and `writeOnly` attributes are never
returned. Unknown attributes, malformed lists, and unsupported subattribute
paths return HTTP 400 rather than silently returning a different projection.

### Group attribute projection

Group projection supports `id`, `schemas`, `meta`, `externalId`, `displayName`,
`members`, `members.value`, and `members.type`. Prefix any path with
`urn:ietf:params:scim:schemas:core:2.0:Group:` to qualify it, for example
`urn:ietf:params:scim:schemas:core:2.0:Group:members.value`. Attribute and
subattribute names are ASCII case-insensitive (RFC 7643 §2.1), as is the schema
URN prefix in a fully qualified path (RFC 7644 §3.10). Responses keep canonical
JSON property names and schema identifiers.

The bare Group schema URN selects or excludes the whole Group representation,
including `meta`, except that `id` and `schemas` are always returned. For this
shorthand, only the `urn` scheme and `ietf` namespace identifier are ASCII
case-insensitive; the namespace-specific string (`params:scim:schemas:core:2.0:Group`)
is case-sensitive (RFC 2141 §5; RFC 7643 §10.2.1 adds no other equivalence).

For `GET <base>/Groups` and `GET <base>/Groups/{id}`, use comma-separated
query parameters, for example `?attributes=displayName,members.value`. For
`POST <base>/Groups/.search`, use arrays in the SearchRequest body, for example
`"excludedAttributes": ["members.type"]`. `attributes` limits the fields
returned. In a SearchRequest body only, exclusions take precedence over inclusions.
Selecting `members` includes all member fields; selecting `members.value` or `members.type` includes only
the named fields in each member object. Excluding a member subattribute
removes just that key, leaving the array and its entries in place, even if an
entry becomes empty. Excluding `members` removes the whole array.

Omitting both selectors returns the default representation. `meta` follows
selection, but a single-resource GET `ETag` always reflects the full resource
version. User, Group, Device and EventSubscription item GETs honor
`If-None-Match` with HTTP weak entity-tag comparison and `*`; a match returns an
empty `304 Not Modified` with the current `ETag` and `Vary: Accept`. Device and
EventSubscription create and list representations also carry `meta.version`, and
create responses include the matching `ETag` header. Stale tags return the normal
resource response. User, Group, Device and EventSubscription PUT, PATCH and DELETE honor
`If-Match` as atomic preconditions. A matching
weak entity-tag or `*` permits the operation; omitting `If-Match` preserves the
existing unconditional behavior, while stale or malformed conditions return
SCIM 412. Device and EventSubscription DELETE remain bodyless 204 responses.
Accept negotiation still applies, and missing or realm-hidden resources return
SCIM 404 before conditional evaluation. Malformed `If-None-Match` lists return a
generic SCIM 400. Unknown schemas or paths (including a bare Group URN with
different case in its namespace-specific string) and malformed selectors
return HTTP 400.

List filters accept Boolean expressions over the supported predicates. On
User and Group collection GETs, malformed structured spellings of the `filter`
query key (such as `filter[]` or `filter.path`) return HTTP 400; unrelated
query parameters remain ignored. Combine predicates with `and` and `or` (with
spaces on both sides), group expressions with parentheses, and negate a
parenthesized expression with `not (FILTER)`.
Mixed `and` and `or` use precedence `not` >
`and` > `or`. Attribute names, comparison operators, and logical tokens are
case-insensitive. For example,
`active eq true and (externalId pr or userName sw "ops-")` matches active Users
that have a non-empty external ID or a user name starting with `ops-`.
Operator words and parentheses inside quoted values are literal text. The
entire decoded filter string is limited to 2048 bytes.

The built-in scalar attributes below support `eq`, `ne`, and `pr`. The
substring operators `co`, `sw`, and `ew` apply to the built-in string
attributes, not `active`:

| List | Built-in filter attributes |
| --- | --- |
| `/Users` | `id`, `userName`, `externalId`, `active`, and `enterprise.{department,employeeNumber,costCenter,organization,division}`. The Enterprise fields also accept the `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:` prefix in place of `enterprise.`. |
| `/Groups` | `id`, `displayName`, `externalId`. |

In collection GET and SearchRequest filters, supported core paths can include
the matching schema prefix, for example
`urn:ietf:params:scim:schemas:core:2.0:User:emails.value` or
`urn:ietf:params:scim:schemas:core:2.0:Group:displayName`.
The entire qualified path, including the URN, is case-insensitive (RFC 7644
§3.10). This does not change bare schema URN comparison. A core prefix cannot
qualify an Enterprise or custom field or another qualified path.

User lists support `emails.value` and Group lists support `members.value`
with `eq`, `pr`, `co`, `sw`, and `ew` in both GET and Search. Each resource
matches once if any stored string `value` matches. For example,
`emails.value ew "@example.com"` includes non-primary addresses, and
`members.value sw "team-"` finds groups with a member ID starting with `team-`.
Use `not (members.value pr)` to find groups without a non-empty member ID.
Both paths use Unicode canonical caseless matching and can be combined with
other predicates. Neither supports `ne` or bracket selectors.

With `pr`, a string is present only if it is non-empty; missing and null
optional strings do not match. The required `id`, `userName`, and `displayName` are
present, and `active` is present for both `true` and `false`.

With `ne`, a stored built-in string must be non-empty and differ from the
literal; missing and null strings never match. `active ne true` matches
`active false` (and vice versa).

For `eq`, `ne`, `co` (contains), `sw` (starts with), and `ew` (ends with),
`id` and `externalId` on both resources are exact (`caseExact: true`): no case folding or
Unicode normalization. User `userName`, the Enterprise strings listed above,
and Group `displayName` use Unicode canonical caseless matching
(`caseExact: false`): normalize both strings to NFD, apply full default case
folding, then normalize to NFD again. For example, `displayName ew "CAFE\u0301"`
matches `Team Café` but not `Café Team`. Substring operators have no wildcards;
an empty literal matches only non-empty stored strings. Missing, null, and
empty stored strings never match a substring operator.

These rules apply only to list filtering. Realm-local exact username
uniqueness on writes and authentication/account lookup behavior are unchanged.

User lists also support `eq`, `ne`, and `pr` on flat custom attributes,
for example `urn:example:scim:schemas:Profile:staffCode pr`. Custom `string`
attributes also support `co`, `sw`, and `ew`. Custom `integer` and `decimal`
attributes also support `gt`, `ge`, `lt`, and `le`,
for example `urn:example:scim:schemas:Profile:amount ge -1.25`. These numeric
operators are not supported on built-ins, Groups, or PATCH value paths.
Custom predicates can be combined with built-in predicates or with one another.
The schema URN and flat attribute name are resolved case-insensitively in the
authenticated realm. Only configured primitive attributes are eligible;
`returned: never`, `mutability: writeOnly`, and complex attributes are not
supported.

| Attribute type | Filter literal and comparison |
| --- | --- |
| `string` | Quoted JSON string; exact with `caseExact: true` (`case_exact: true` in config), otherwise Unicode canonical caseless (canonical normalization and full default case folding). For `eq`, `ne`, and substring operators, transform the stored string and the literal before comparing in caseless mode. For example, `sw "MASSE"` matches `Maße Café` only in caseless mode. |
| `boolean` | Unquoted `true` or `false`. |
| `integer` | Unquoted JSON integer, from −2⁶³ through 2⁶⁴−1, without a decimal point or exponent. |
| `decimal` | Unquoted JSON number, compared by exact base-10 value; `1`, `1.0`, and `1e0` are equal. |
| `dateTime`, `binary`, `reference` | Quoted JSON string valid for the configured type (RFC 3339, base64/base64url, or a URI reference, respectively). `eq` and `ne` compare the decoded JSON strings exactly, without normalizing timestamps, base64 encodings, or URIs. |

Each comparison on a multi-valued custom attribute takes a scalar literal and
matches if any eligible array element satisfies the predicate. Custom `ne` uses
the same comparison rules as `eq`: a correctly typed value must differ from the
literal. For example, `urn:example:scim:schemas:Profile:badges ne "gold"`
matches `["gold", "silver"]` but not `["gold", "gold"]`; it is not the negation of
an array-level `eq`. Missing, null, wrong-typed, or wrong-shape values do not
satisfy `ne`, and an empty array has no matching element. Predicates joined by
`and` can match different elements of the same array.

Custom substring predicates do not match missing, null, empty, wrong-typed,
or wrong-shape values, and an empty literal matches only non-empty strings.
Substrings are literal text: `%` and `_` are not wildcards, and JSON escapes are
decoded before comparison.
Numeric comparisons do not round or coerce strings; missing values, nulls,
and values of the wrong type or shape do not satisfy a range predicate.
For `pr`, a non-empty string or any other non-null primitive value (including
`false` and `0`) is present. A multi-valued attribute matches if any element
is present. Each matching resource is returned at most once, even if multiple
predicates match. A valid built-in literal of the wrong type makes that
predicate false for supported `eq`, `ne`, `co`, `sw`, and `ew` comparisons.
That false result combines normally with other predicates, including under
`not`. Negation tests the completed child expression: `not (externalId eq
"ref")` also matches resources with no external ID, unlike `externalId ne
"ref"`. On a multi-valued custom attribute, `not (attribute eq "gold")`
requires that no eligible element match `eq`; `attribute ne "gold"` instead
requires an eligible element that differs.

Every predicate is validated even if it cannot affect the result. Malformed
expressions or literals, wrong-typed custom literals, unsupported operators,
unknown attributes, complex attributes, and list value paths return HTTP 400
with `scimType: invalidFilter` for both GET and POST `.search` (RFC 7644 §3.4.2.2).
The grouping syntax applies only to list filters, not PATCH selectors.
Filtering does not change response projection. SCIM collection responses return
`totalResults` before paging, with `startIndex` defaulting to 1, `count` defaulting
to 100, and an effective page size capped at 200. Collection GETs also return
HTTP 400 for malformed structured spellings of `filter`, `startIndex`,
`start_index`, `count`, or `cursor` (for example, `count[]`); unrelated query
parameters are ignored.

Pagination mode depends on `cursor`. Without a cursor, index pagination applies:
an explicit `count` above 200 is capped at 200 for that page. User/Group and Root Search
index responses include `nextCursor` when `count` is nonzero and more results
remain. Device and EventSubscription index responses with `count` omitted or at most
200 never include one; an index request with `count` above 200 is capped at 200 but
includes `nextCursor` when more results remain, which clients follow with the original
requested `count`. An issued cursor records the original requested `count`.
Each continued page remains capped at 200, even when the encoded count exceeds
200. An explicitly empty `cursor` (`cursor=`) starts cursor pagination at the
first result; a `count` above 200 is invalid there. A nonempty cursor takes
precedence over `startIndex` and continues only the original collection and
resolved realm; User/Group cursors also bind the filter and normalized sort,
Root cursors bind the raw filter and normalized sort; Device and EventSubscription
cursors bind the raw filter, normalized sort, projection parameter and its paths. Pass `nextCursor` as
`cursor` in the URL or JSON SearchRequest body and repeat the filter and sort
where applicable. On continuation, an omitted `count` uses the default of 100,
so omission is valid only when the cursor encodes 100; otherwise send the exact
encoded count. A `count` above 200 on an explicitly empty cursor, or a
continuation whose effective count differs from the encoded count, returns
HTTP 400 with `scimType: invalidCount`.
Invalid, expired, or older unscoped cursors
return HTTP 400 with `scimType: invalidCursor`; GET and POST use the same SCIM
Error shapes.
This is a limited subset, not general SCIM filter conformance.

Every SCIM write body must be a JSON object; malformed or unknown fields in
schema-validated complex containers cause HTTP 400 without applying the write.
`name` takes an object of strings, `emails` an array of objects whose `primary`
is a boolean and whose other advertised subattributes are strings, `members`
an array of member objects, and the Enterprise User extension an object. The
Enterprise `deprovisioned_at` marker remains server-owned: client values are
stripped and only the authoritative timestamp is returned.
User and Group POST, PUT, and Bulk write bodies match supported top-level SCIM
attribute names case-insensitively and canonicalize accepted names. Unsupported
top-level names and duplicate case-insensitive aliases return HTTP 400. The
internal `realm` field remains exact, and an authenticated realm takes
precedence; supplied server-owned `id` and `meta` fields are ignored.

POSTs to the Device and EventSubscription collection URLs (without `/.search`) are create-only and return `201 Created` for a new ID. IDs are unique across realms within each resource type. Reusing an existing ID, even in the authenticated realm, returns a SCIM `409 Conflict` with `scimType: uniqueness` and leaves the existing resource unchanged. The authenticated context, not a supplied body realm, determines ownership.

Device and EventSubscription collection GETs accept only `realm`, `startIndex`,
`count`, `cursor`, `filter`, `sortBy`, `sortOrder`, `attributes`, and `excludedAttributes`.
`POST <base>/Devices/.search` and `POST <base>/EventSubscriptions/.search`
return the same lists using the SearchRequest schema and realm/cursor rules
above. Only `realm` and `cursor` may appear in the search URL. Send the other
parameters in JSON, using arrays of individual paths for `attributes` or
`excludedAttributes` instead of comma-separated strings. Both methods accept
`sortBy=id` (bare or qualified with the collection's schema) and optional
`sortOrder=ascending` (default) or `descending`. Paths and directions are
case-insensitive. `sortOrder` requires `sortBy`. Repeat an explicit sort on
cursor continuation: even ascending ID sort has a distinct scope from no sort.
For example, to list active flags and locations:

```json
{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["active","meta"],"count":10}
```

Use the returned item location for an ID of `.search` (`%2Esearch`), since
the literal route is reserved for searches. Both GET and POST searches accept
one `id eq "value"` filter; Devices also accept `externalId eq "value"`.
Use a bare attribute or prefix it with the collection’s schema URI and a colon
(including `https://github.com/t-koba/qid/scim/schemas/EventSubscription:id`).
Paths and `eq` are ASCII case-insensitive. Values must be quoted strings and
match exactly, including case. For example,
`GET <base>/Devices?filter=externalId%20eq%20%22Lab-1%22` selects devices
with external ID `Lab-1`. Repeat the same filter on cursor continuation.

Item GETs, POST creates, PUT and PATCH support the same URL response
projection as collection GETs (RFC 7644 §3.9): `attributes` and `excludedAttributes` are
mutually exclusive and take comma-separated paths from the corresponding
resource type in root search above. Projection parameter names and attribute paths (including schema
prefixes) are ASCII case-insensitive; a bare Device schema URN uses URN
lexical comparison. Duplicate parameters, empty paths and paths for another
type return HTTP 400 before lookup or mutation. Selection affects only the
response body: writes still apply all submitted changes, the ETag covers the
full resource, and `Content-Location` and create `Location` are unchanged.
Responses retain canonical names, `id` and `schemas`.
`meta` follows selection. Empty DeviceMetadata objects and their schema URI
are omitted. For example,
`GET <base>/Devices?attributes=displayName,meta` keeps the same version and
location as an unprojected response. Likewise, `GET <base>/Devices/<id>?attributes=displayName`
omits `meta` but preserves `Content-Location` and the full resource ETag for
`If-None-Match`. Repeat the same projection parameter on cursor
continuation, even when switching between GET and POST. Order, duplicate
paths and path case do not affect scope. URL parameters trim whitespace around paths; JSON search arrays do not.

Results are ordered by ID within the resolved realm; an
authenticated realm takes precedence over the query parameter. `startIndex` defaults
to 1; values below 1 select the first result. Pagination uses the shared count
and cursor rules above, including over-cap index behavior and continuation
count validation. Use `cursor=` to start cursor mode; cursor-mode responses
include `nextCursor` only when results remain. Zero or negative counts on an
index request or empty-cursor first page return an empty page with the full
matching total in the resolved realm. The SCIM ListResponse includes `schemas`, `totalResults`, `startIndex`,
`itemsPerPage`, and `Resources` (plus `nextCursor` when a cursor is issued).
Unsupported filters or sorts, malformed values, and unknown query keys return a SCIM
Error with HTTP `400`. Unsupported or malformed filter expressions report
`scimType: invalidFilter`; invalid cursors report `invalidCursor`.

Device and EventSubscription writes accept only the implemented attribute names;
any other name is rejected with `400` instead of being dropped.

The Device resource advertises the implemented RFC 9944 core subset: required, mutable `active`, optional mutable `displayName` and `mudUrl`, and the common SCIM `externalId`. This SCIM `active` value is provisioning data only; it is not bound to QID authentication-device records or access enforcement. The resource does not advertise the read-only `groups` attribute or RFC 9944 protocol-specific extensions because they are not implemented. QID's optional `https://github.com/t-koba/qid/scim/schemas/DeviceMetadata` extension carries the existing `manufacturer`, `model`, `os`, `osVersion` and `lastSeen` values; those fields are not claimed as an RFC 9944 extension. `POST <base>/Devices` takes required `active`, optional `id` (the server assigns one when it is omitted), `externalId`, `displayName`, `mudUrl`, the optional QID metadata extension, and the `realm` scoping attribute the User and Group writes share. Responses include only set optional attributes; `active` is returned by default, and the QID extension schema is listed only when at least one metadata attribute is present.

`POST <base>/EventSubscriptions` takes `id` (optional), `callback`, `eventTypes`, `enabled` (default `true`), the same `realm` scoping attribute, and `createdAt`, which is server-owned, so a supplied value is accepted and ignored. A `schemas` entry outside the implemented schemas is rejected the same way. Responses do not echo `realm`, because ownership follows the authenticated token.

Device and EventSubscription item PUT and PATCH update existing resources only
and return `200 OK` with the same body, weak `ETag`, and `Content-Location` as
GET. PUT replaces writable state. A Device PUT must include the required
`active` attribute; omitting it returns `400`. Omitted optional writable Device
attributes (`externalId`, `displayName`, `mudUrl`, and QID metadata fields) are
cleared. EventSubscription PUT requires `callback` and `eventTypes`, while
omitted `enabled` resets to `true`. The path ID and stored realm are preserved,
as is a subscription's `createdAt`. Client-supplied values for those fields and
`meta` are ignored on PUT. PATCH applies `add`, `replace`, and `remove`
operations in order and rejects unsupported paths and attempts to modify
server-owned fields. Device core
attributes can be addressed by their names or under the core Device schema URN;
QID metadata attributes can be addressed as
`https://github.com/t-koba/qid/scim/schemas/DeviceMetadata:<attribute>` or in
the metadata object. Replacing the whole metadata object clears omitted
optional fields, while `add` merges the supplied object and `remove` clears the
metadata extension. Removing required `active` is rejected.
For EventSubscription, `add` on `eventTypes` accepts one string or an array of
strings and appends each value idempotently; event type identifiers are
case-exact, matching delivery. `replace` on `eventTypes` sets the array (a
single string counts as a one-element array). Removing optional `enabled`
resets it to its create default, `true`; required `callback` and `eventTypes`
cannot be removed. An empty `eventTypes` is rejected on PUT and every PATCH
form, including `replace` with `[]` and pathless `replace`, without partial
mutation. Value-path selectors such as
`eventTypes[value eq "user.created"]` are rejected with `invalidPath` because
`eventTypes` is a multi-valued string, not a complex attribute (RFC 7644 §3.5.2).
Callback URLs must pass the owning realm's HTTPS callback allowlist checks on both methods.

Inbound SCIM is an isolated provisioning registry: setting `active` to false or deleting a user affects only the SCIM record. Direct and Bulk User DELETE remove the SCIM resource by default, so a subsequent GET returns HTTP 404; unrelated query parameters are ignored. The single boolean query parameter `hard_delete=false` is a qid-specific extension that keeps the previous soft-deprovision behavior: it deactivates but retains a readable inactive (`active:false`) SCIM resource instead of removing it. Standard clients needing reversible deprovisioning should use `PATCH active=false` rather than `hard_delete=false`. Malformed structured keys, duplicate values, and non-boolean values return HTTP 400 without changing the record. There is no binding from a SCIM user to a login identity, so SCIM mutations do not revoke sessions or tokens — suspension policy must define that binding explicitly before it can act on login state.

Lifecycle deprovision timestamp (`deprovisioned_at`) is server-owned: directory and HR sync are the only writers, SCIM create never sets it, PUT/PATCH preserve it, and the SCIM `enterprise` extension only projects the trusted value (a client-supplied or legacy `enterprise.deprovisioned_at` marker is stripped on write and never rendered when the authority is `None`). Legacy `enterprise_json` markers from before the server-owned column existed are not trusted and are never backfilled; old rows read as `None` until a lifecycle transition stamps them. Preserve historical evidence only through an explicit reviewed migration. LDAP disabled snapshots stamp the first transition and preserve it across repeated snapshots; reactivation (LDAP enabled snapshot or HR joiner/mover that sets `active`) clears the timestamp and stale marker so a later disable gets a fresh timestamp.

## SAML

Installed when any realm enables SAML; each endpoint also checks that the requested realm enables SAML.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/saml/:realm/metadata` | IdP metadata. |
| `POST` | `/saml/:realm/sso` | SSO endpoint. |
| `POST` | `/saml/:realm/slo` | SLO endpoint. |
| `GET` | `/saml/:realm/slo/initiate` | Initiate SLO. |
| `POST` | `/saml/:realm/artifact` | Artifact resolution. |
| `POST` | `/saml/:realm/attribute-query` | Strict signed SOAP 1.1 AttributeQuery; configured realm-local SP certificate required. |

SP-initiated SLO requires a signed LogoutRequest from a configured realm-local
SP and a nonempty NameID resolving to a user in that realm. Email-format NameIDs
resolve by email; unformatted NameIDs resolve by user ID. Persistent NameIDs are
non-public, secret-keyed pairwise values bound to the realm issuer, user and
requesting SP, so they are not invertible: the subject comes from the signed,
SP-bound, same-realm SessionIndexes (at least one is required) and the supplied
value is compared to the subject's derived persistent NameID in constant time.
Raw user IDs, values derived for another SP or secret, and requests without a
usable `pairwise_subject_secret` are rejected. Other formats are rejected. SSO issues encrypted, SP-bound SessionIndexes using
AES-256-GCM and key material derived from the realm's IdP signing private key
PEM. SSO and SP-initiated SLO require a readable
`protocols.saml.idp_signing_key_pem_path`, even when response signing is disabled;
a missing or unreadable key fails closed with a configuration error. Each index
hides the session ID and authenticates the verified requester's SP entity ID.
Malformed, unbound (including legacy plain session IDs), wrong-key and wrong-SP
indexes reject the request with `400`. A SessionIndex is not a bearer secret:
a signed LogoutRequest and a matching NameID are still required. Rotating the
IdP signing key (or changing its PEM bytes) invalidates previously issued
indexes. Every existing same-realm
session selected by a bound index must belong to the NameID user; a missing,
unknown or mismatched subject also rejects with `400`. The entire selection is
validated before any revocation. Missing and foreign-realm sessions referenced
by valid bound indexes are ignored, and repeating a valid logout is idempotent.
For persistent NameID the selected sessions themselves identify the subject, so
sessions belonging to different users are rejected before any revocation.

Cutover to persistent NameID changes the SP-visible subject: an SP keyed by a
raw user ID sees a new principal, and a NameID issued before the cutover no
longer works for SP-initiated logout. Add and pin a `pairwise_subject_secret`
and configure the SP for the persistent format first; qid only issues the new
value in an SSO assertion requested with that format. Follow the canonical
[persistent NameID cutover](configuration.md#persistent-nameid-cutover) sequence:
relink SP accounts from a fresh SSO assertion, drain old sessions while keeping
that fresh session live, verify persistent-format AttributeQuery while its
issuing session is live, and only then verify SP-initiated SLO with a bound
SessionIndex and the new NameID. Raw user IDs are not accepted under the
persistent format.

### AttributeQuery subset

Requires `protocols.saml.enabled` (default `false`) and an SP's
`service_providers[].signing_certificates` in the requested realm (default empty,
so no requester is trusted). The request must be a SOAP 1.1 Envelope containing
only one direct Body, containing only one direct SAML protocol AttributeQuery.
The query must have one direct assertion-namespace Issuer, one direct XMLDSig
Signature, and one direct Subject containing one NameID. SOAP headers, alternative
subjects, Extensions and attribute selectors are unsupported and rejected.

Only configured certificates are tried; unsigned Issuer and document KeyInfo do
not select or supply trust. The strict [XMLDSig subset](standards.md) verifies the
query's exact `#ID` target before Issuer, ID, NameID and Format are read from that
same verified node. The verified Issuer must equal the SP owning the verifying
configured key. Duplicate/decoy queries, ID aliases and wrapped targets fail
closed. No arbitrary XMLDSig or generic-SP interoperability is claimed.

Email-format NameIDs use realm-local email lookup; unformatted and other
non-persistent formats use realm-local user ID lookup. Persistent-format
NameIDs resolve only through the reverse binding written when SSO issued that
value: the authenticated SP and the exact supplied value select one binding
keyed by realm, SP and issued value. The subject comes from that binding's
session and user, never from the NameID text. The stored value and the
pairwise-secret fingerprint are compared in constant time; the binding must be
unexpired and its issuing session still active, in the same realm and owned by
the bound user. Raw user IDs, values issued to another SP or derived under a
different secret, missing/unusable secrets, missing, expired or revoked
bindings/sessions, and any storage error fail closed with HTTP 403
`RequestDenied`; no value is reflected in the response. Query time never
enumerates realm users or scans sessions. SSO is the only writer of these
bindings; they end with the issuing session's absolute expiry and the writer
sweeps expired rows under a bounded limit. Email and unformatted ID lookup are
unchanged. Foreign-realm and missing subjects in those paths both return
`UnknownPrincipal` without attributes. The existing SP
`attribute_release_policy` applies to `email` and `displayName`: a nonempty list
releases only listed names; an empty list releases both available attributes.
This does not alter SSO attribute-release behavior. Successful SOAP Responses
contain an unsigned SAML Assertion with its own ID, Version, IssueInstant and
direct IdP Issuer. Its Subject/NameID preserves the verified query's exact value
and Format (including absent Format), and its AttributeStatement contains only
attributes permitted by that SP's release policy. The Response's InResponseTo is
the verified query ID. Both Response and Assertion remain unsigned; no response
signing, encryption, freshness/replay guarantee or full SAML conformance is claimed.

Authentication/profile failures return HTTP 403 with `RequestDenied`; unknown
principals return HTTP 200 with `UnknownPrincipal`; repository failures return
HTTP 500 with a generic `Responder` status. Failure responses do not echo request
IDs, subject values, parser/storage details or attributes. Disabled/unknown
realms return HTTP 404.

## FedCM, federation, CIAM

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/.well-known/web-identity` | FedCM web identity manifest. Lists the configured realms that enable the FedCM protocol. |
| `GET` | `/.well-known/fedcm.json` | FedCM config of the realm that enables the FedCM protocol. Absent when no realm enables it; ambiguous (`400`) when several do. |
| `GET` | `/realms/:realm/.well-known/fedcm.json` | FedCM config of one realm. Absent for a realm that does not enable the FedCM protocol. |
| `GET, POST` | `/api/v1/:realm/fedcm/accounts` | List/create FedCM accounts. Served only for a realm that enables the FedCM protocol; absent (`404`) for every other realm. |
| `POST` | `/api/v1/:realm/fedcm/token` | Generate FedCM token. Served only for a realm that enables the FedCM protocol; absent (`404`) for every other realm. |
| `GET` | `/.well-known/openid-federation` | Federation entity statement. |
| `POST` | `/federation/v1/trust-chain/validate` | Validate trust chain. |
| `POST` | `/federation/:realm/discover` | Discover inbound provider. |
| `GET` | `/federation/:realm/transaction/start?provider=<id>` | Issue a browser-bound, single-use transaction proof for an enabled inbound OIDC/social provider; returns `{state, expires_in}` and sets `__Host-qid-federation-tx`. |
| `GET` | `/federation/:realm/oidc/callback` | Shared OIDC broker callback. Requires `state` to be the proof from `transaction/start` plus the matching cookie; proof failures are rejected before token exchange or identity writes. `iss`, when supplied, must exactly match the issuer of the provider selected by the proof. Without `iss`, the proof-selected provider must be unambiguous; when several enabled OIDC-code providers (`oidc`, `entra_id`, `google_workspace`, `okta`) share this target, use the provider-specific path below instead. Only those kinds may be selected here: another provider kind is rejected with `400 provider_kind_mismatch` before exchange. Providers configured with `authorization_response_iss_parameter_supported: true` must always supply `iss` here. |
| `GET` | `/federation/:realm/oidc/:provider/callback` | Provider-specific OIDC callback for OIDC-code providers (`oidc`, `entra_id`, `google_workspace`, `okta`) whose upstreams omit `iss`. Requires the same proof and cookie; a path that differs from the proof-selected provider's canonical id is rejected with `400 provider_mismatch` before exchange. `iss`, when supplied, must still exactly match that provider's issuer. Providers configured with `authorization_response_iss_parameter_supported: true` must always supply `iss` here too. |
| `POST` | `/federation/:realm/saml/acs` | SAML inbound ACS. |
| `POST` | `/federation/:realm/spnego/negotiate` | Negotiate SPNEGO for an enabled realm provider. |
| `GET` | `/federation/:realm/social/:provider/callback` | Social login callback addressed by a configured `social_provider` alias. Requires the proof and matching cookie; proof failures are rejected before token exchange or identity writes. `iss`, when supplied, must exactly match the issuer of the proof-selected provider. Without `iss`, the alias must match only one enabled social provider; shared aliases need `iss`. Providers configured with `authorization_response_iss_parameter_supported: true` must always supply `iss` here. |
| `GET` | `/federation/:realm/social/id/:provider/callback` | Provider-specific social callback addressed by canonical provider id. Requires the same proof and cookie; a path that differs from the proof-selected provider's canonical id is rejected before exchange. This path is always distinct, even when another provider uses the id as its alias, so `iss` is not required unless the provider advertises `authorization_response_iss_parameter_supported: true`; when supplied, `iss` must still match exactly. |
| `POST` | `/api/v1/:realm/ciam/profile/plan` | CIAM profile plan. |
| `POST` | `/api/v1/:realm/ciam/profile/submit` | Submit progressive profile. |
| `POST` | `/api/v1/:realm/ciam/passwordless/migrate` | Passwordless migration. |
| `GET` | `/api/v1/:realm/ciam/passwordless/campaign` | Passwordless campaign. |
| `POST` | `/api/v1/:realm/ciam/consent/evaluate` | Preview consent using supplied claim lists. With a user session, add only valid, unrevoked grants for the current registration whose grant time has arrived. |
| `POST` | `/api/v1/:realm/ciam/consent/grants` | Grant consent. Grant IDs are global and bound to `(realm, user, client)`; foreign-owner ID reuse returns `409 Conflict` without changing the incumbent. Same-owner updates remain supported. |
| `POST` | `/api/v1/:realm/ciam/identity-links` | Session authentication required; all writes return `400 Bad Request` because this surface has no provider proof. No link or create audit is persisted. |
| `POST` | `/api/v1/:realm/ciam/identity-links/lookup` | Lookup a verified identity link only. |
| `GET` | `/api/v1/:realm/ciam/users/:user_id/identity-links` | List identity links. |
| `DELETE` | `/api/v1/:realm/ciam/identity-links/:link_id` | Delete identity link. |
| `GET` | `/api/v1/:realm/ciam/privacy/:user_id` | Privacy dashboard. |
| `POST` | `/api/v1/:realm/ciam/verification/issue` | Issue an email ownership challenge to the authenticated session owner’s stored email; configured delivery required. |
| `POST` | `/api/v1/:realm/ciam/verification/confirm` | Confirm a persisted email challenge for the authenticated same-realm session owner; bounded attempts and atomic one-use verification. |
| `POST` | `/api/v1/:realm/ciam/password-reset/issue` | Public, generic password-reset issuance; uses the realm-local user’s stored email and configured delivery. |
| `POST` | `/api/v1/:realm/ciam/password-reset/consume` | Atomically consume a password-reset token, replace the password and revoke the account's existing sessions in that realm. |
| `POST` | `/api/v1/:realm/ciam/protection/evaluate` | Protection/risk evaluation. |

### Email verification

There is no public signup route. User creation at `/admin/api/v1/:realm/users`
requires admin authority and starts with `email_verified=false`; an unverified
account can authenticate with its password. Both verification routes require an
active browser session in the path realm. Issuance accepts only `{}` and resolves
the user and recipient from that session and the repository. It always sends an
email with purpose `email_verification`; callers cannot select identity, address,
channel, purpose, time or policy. Unknown request fields are rejected.

Configure `server.notification` and the realm's
`authentication.email_verification` policy (see [configuration](configuration.md)).
Without both configuration and a composed transport, issuance returns `503`.
Before delivery, atomic repository admission checks that the session owner still
belongs to the realm, has the same stored address and remains unverified, then
persists the challenge under the realm/user/purpose issuance budget (default
5 per rolling 3600 seconds). Suppression or ineligibility returns `400` with
`{"error":"email verification challenge unavailable"}` and sends nothing.
Only adapter acceptance (`sent=true` and HTTP-equivalent status `200..299`)
appends a redacted delivery-acceptance audit event; this is not proof of address
ownership. Transport failure or non-acceptance returns `503` without logging
adapter error details or returning the challenge ID. The persisted challenge
remains unconsumed and counts against the budget, so delivery failures and
concurrent requests cannot bypass the limit. The success
response is only `{"challenge_id":"verify_…","expires_at_epoch_seconds":…}`.
Neither the secret, hash, recipient nor user ID is returned. Delivery contains
both the challenge ID and a random 32-byte base64url secret (the `code`).

Confirmation accepts only `{"challenge_id":"verify_…","code":"…"}` (each string
at most 128 bytes), with no client-supplied hash, expiry or time. It loads the
persisted realm/owner/address/purpose binding and uses server time. Only a
versioned, domain-separated SHA-256 hash of the high-entropy secret and binding
is stored; confirmation survives process restarts and does not require a live
notification adapter. A valid attempt atomically verifies the user's still-exact
stored email and consumes the challenge. Active mismatches spend the configured
attempt budget; unknown, foreign, wrong-owner, stale-email, consumed, exhausted
and expired challenges are refused with `400`. Expiry is inclusive (`now <=
expires_at`). Success returns `{"verified":true}`; replay cannot succeed.

Delivery happens before persistence, so a storage failure can leave an unusable
message; retry issuance in that case. If persistence succeeds but the audit or
HTTP response fails, the ID included in the message permits confirmation from
the owning session without needing the issue response. This is not public
registration or password-reset initiation.

### Password reset

`POST /api/v1/:realm/ciam/password-reset/issue` is public and takes exactly
`{"user_id":"…","device_id":"…"}`. `user_id` is required and nonempty;
`device_id` is optional (omitted or null means no device binding). The user ID
is only a lookup selector inside the path realm; qid resolves the destination
from that account's stored email. Unknown fields, including `risk`, `ttl_seconds`
and caller-selected time/expiry/accounting, are rejected with `400`.
The realm's `authentication.password_reset` policy sets `ttl_seconds` (default
900, positive), `max_issuances_per_window` (default 5, positive u32), and
`issuance_window_seconds` (default 3600, positive). Creation and expiry are
server-derived. A stored email and both `server.notification` and
a composed transport are required. The reset mail contains the one-time token;
the record holds SHA-256 digests of the secret and exact delivery address,
not the plaintext values. The account's current email must match at admission
and again when replacing the password. A contact change can race delivery,
but a proof sent to a different mailbox cannot authorize a reset. Successful
consumption clears the address digest without refunding the issuance budget.

For every well-formed request the route returns the same `202` response:
`{"message":"If the account is eligible, password reset instructions may be sent."}`
This response is not proof that a user exists or that a message was sent. Unknown
users, accounts without a stored email, unconfigured delivery, over-budget or
capacity-suppressed requests, and adapter or persistence failures do not disclose
their outcome. Account lookup uses the path realm, destination is never
caller-selected, and no session or public registration is added. The lookup is
performed on the request path; challenge persistence, adapter delivery and the
redacted delivery-acceptance audit run in a background task so provider latency
does not become an account-existence oracle.

Token insertion atomically enforces the rolling budget per `(realm, user)`.
At server creation time `t`, all token records created at or after
`t - issuance_window_seconds + 1` count, including expired, consumed and
failed-delivery tokens. A token at exactly `t - issuance_window_seconds` no longer
counts. A request predating the latest issuance is suppressed, even if the
quota has room. An eligible issuance that persists a token spends one unit even
if delivery fails; retries do not refund it. Over budget, neither a token nor a
mail is created. These counters persist with the token records, across restart
(and across instances using the same SQL repository).

`server.notification.max_concurrent_deliveries` bounds background reset work
in the interactive notification pool and Shared Signals/OIDC back-channel
callback work in a separate pool, each across realms in one process (default 16,
positive).
Password-reset slots are acquired without waiting before spawning and held
through persistence, send and audit. With no slot, the reset request is suppressed
without a task, token or budget charge; it is not queued for later delivery. The
callback limit is independent, so stalled Shared Signals or logout delivery
cannot consume interactive notification slots. This process-local resource bound
is not a distributed ingress limiter. qpx owns ingress/IP enforcement; qid does
not trust `X-Forwarded-For` or implement caller-IP throttling here.
A stopped process may cancel an in-flight delivery; retrying can create another
independent token only within the configured budget. Existing tokens retain their
own expiry and one-use semantics. Adapter errors and message bodies are never
logged, and the response contains no user ID, challenge ID, address, token,
expiry or delivery reference.

`POST /api/v1/:realm/ciam/password-reset/consume` takes `token_id`, `token`,
`new_password` and the matching `device_id` if one was bound at issuance.
The server checks the realm, device, token proof and single-use state before
applying the realm's password policy. A password shorter than
`authentication.password.min_length` (default 15 Unicode code points) returns
`400 password_too_short` without screening, hashing or consuming the proof.
The server repeats the proof checks under lock, using server time from issuance through
expiry inclusive, and atomically replaces the credential and consumes the token. It
also revokes every non-revoked browser session for that user in the same realm,
so previously signed-in browsers must authenticate again. Issuance does not mark
the stored email verified, and prior email verification is not required:
possession of the stored mailbox is demonstrated by the reset token itself.

Identity links are written only by trusted federation callbacks after validating provider
assertions. The session-only POST surface rejects both `verified: true` and
`verified: false` after authentication with `400 Bad Request`; a local session is
not proof of control over an external identity. List/delete and the privacy dashboard
remain available to the owning session; external-subject lookup ignores unverified
legacy rows, which cannot authenticate or reserve a subject.

At the storage boundary, identity-link IDs are global and bound to
`(realm_id, user_id, provider, external_subject)`. Reusing an ID for another owner or
identity key conflicts without changing the incumbent. Same-owner profile/contact
updates and verification promotion remain supported, but verified links cannot be
downgraded. External subjects are unique per realm/provider among verified links
only; a trusted verified mapping can coexist with unverified legacy rows.

## AAuth Person Server

A realm with `protocols.aauth.person_server_issuer`
serves Person Server Metadata and its JWKS on that dedicated host only; every
other host (including the main public host) gets `404` for those paths, and an
unknown path on the Person Server host is `404` with no realm or key disclosure.
The request `Host` matches the configured identifier's host case-insensitively
(an explicit `:443` is accepted at the HTTP layer); the served `issuer` is
always the configured identifier byte for byte.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/.well-known/aauth-person.json` | Person Server Metadata for the realm mapped from the request `Host`. Always returns `issuer` (exactly the configured origin) and `jwks_uri` on that origin, plus `person_token_endpoint` (`{issuer}/person-token`) only when person-token issuance is operational (a subject secret is configured for the realm and the signer holds a key). No authorization/token endpoints are advertised. `404` on a wrong host or when the realm disables the surface. |
| `GET` | `/.well-known/jwks.json` | Person Server JWKS for the realm mapped from the request `Host`, served through the existing JWKS machinery. `404` on a wrong host or when the realm disables the surface. |

Pairwise subjects (`qid_core::aauth::pairwise_subject_for_issuer`) are
HMAC-SHA256 over a domain-separated, length-prefixed message keyed by the
Person Server-held secret, binding the Person Server issuer as well as the
person and resource. The secret is
independent of signing keys: rotating signing keys does not change subjects,
while rotating the secret changes every `sub` and requires operator action.
Discovery advertises `issuer` and `jwks_uri`, plus `person_token_endpoint` only when issuance is operational; the consent endpoints below exist internally but are not advertised.

Agent requests are signed per the RFC 9421 profile (`qid_oidc::aauth::verify_agent_request`,
`verify_agent_post_request`):
`Signature-Key` carries the agent JWK inline as `hwk=<base64url>`, `Signature-Input`
covers exactly `@method`, `@authority`, `@path` and `signature-key` with an integer
`created` for `GET` polling, and additionally `content-digest` (exactly those five,
in any order) for `POST /person-token`, and `Signature` carries the raw Ed25519
(`EdDSA`) or P-256 (`ES256`) signature over that base. `POST /person-token` must also
send `Content-Digest: sha-256=:base64(SHA-256(body)):` over the exact raw JSON body
bytes; the signature covers that header value and the server compares the presented
digest against the body in constant time before parsing. `created` must be within
60 seconds of server time. Replays are recorded in shared storage keyed by the
(realm, issuer, key thumbprint, SHA-256 of the raw signature bytes) tuple, expiring
at `created` plus the 60-second window; replicas sharing the store share replay
state. A second acceptance of the same signature — on any instance — is rejected.
Failures are HTTP 401 with an `AAuth-Error` header carrying only the machine code
(`invalid_request`, `invalid_input`, `invalid_signature`, `unsupported_algorithm`,
`invalid_key`, `unknown_key`).

Person-token consent (step 5b) and issuance (step 5c) endpoints live on the Person Server host only (any other host gets `404`); the consent endpoints are not advertised in discovery. A signed agent request that matches an active consent grant is issued a person token (step 5c, draft sections 7.1.2 and 11.6.3): `200` with `{person_token, expires_in}` and `Cache-Control: no-store`. The JWT uses header `typ: aa-person+jwt` and claims `iss` (the Person Server issuer), `dwk: "aauth-person.json"`, `aud` (the requested resource), `sub` (the pairwise directed id for the user and resource), `cnf.jwk` (the enrolled agent public key), `jti`, `iat`, and `exp`, with no scope, account, or extra authority claims. `exp` is the earliest of `iat + 3600`, the agent enrollment expiry, and the consent grant expiry, so a token lives at most one hour and never outlives the enrollment or the grant. Issuance fails closed with `501 unsupported` when no subject secret is configured for the realm or the signer holds no key. Revoking consent or the enrollment stops future issuance; already-issued tokens stay valid until their `exp` (at most one hour) — revocation does not retract issued tokens. Only the direct profile is supported: one realm per Person Server issuer on its dedicated HTTPS host, with no federation, mission, upstream-token, or subagent-delegation flow. Agent keys are enrolled and revoked through the admin API `GET/POST /admin/api/v1/:realm/aauth/enrollments` and `POST /admin/api/v1/:realm/aauth/enrollments/:agent_id/revoke` (`security.admin`, audited as `aauth.agent_enrollment.put`/`.revoke`); no database edits or manual provisioning step exists. The agent key must already be enrolled for the user (unknown keys are `401 unknown_key`); the Person Server performs no resource-side enforcement — the named resource server validates the token signature against the advertised JWKS and enforces access, since the token identifies the person only and carries no scope or account. Expired interactions and grants are reclaimed by `qid-worker push-cleanup`; without that external schedule they remain stored until cleanup runs.

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/person-token` | Signed agent entrypoint. Requires `Content-Digest: sha-256=:base64(SHA-256(body)):` over the raw JSON body bytes with `content-digest` in the covered components (missing header is `401 invalid_request`, wrong set or an uncovered digest header is `401 invalid_input`). Verifies the agent signature first (failures keep the §5.4 `AAuth-Error` denial shape), then compares the presented digest against the body in constant time (`401 invalid_signature` on mismatch) before parsing or storing, so a signature cannot be replayed with altered bytes. Only then must the JSON body parse as an object with duplicate members rejected and a canonical `resource` origin (`400 invalid_request` otherwise); `mission_s256`, `upstream_token` and `subagent_token` must be absent or null, unknown fields are rejected, `capabilities` must be an array of strings when present, and `justification` is accepted and ignored. An active grant for the exact (realm, issuer, agent, key, user, resource) tuple is issued a person token as above (`200` with `person_token` and `expires_in`; an expired grant falls through to the interaction flow); without one the agent must name the `interaction` capability or the user is unreachable (`403 user_unreachable`). Otherwise a pending interaction is stored and the agent gets `202` with `Cache-Control: no-store`, `Retry-After: 5`, `Location: /person-token/pending/{id}` and `AAuth-Requirement: requirement=interaction; url="{issuer}/person-token/interaction"; code="{grouped}"`. This path is exempt from CSRF protection as a signature-authenticated route (in sync with `qid_oidc::aauth::PERSON_TOKEN_PATH`). The `GET /person-token/pending/:id` poll keeps the exact base four with no body digest. |
| `GET` | `/person-token/interaction?code=` | Browser-session lookup for the bound user (`401` without an active same-realm session). The code is normalized (trim, strip `-`/space, uppercase, `I`/`L` to `1`, `O` to `0`) and must be 16 Crockford symbols (`410 invalid_code` otherwise, as for unknown codes, codes bound to another user, and non-pending interactions). A pending interaction past its expiry is `408 expired`. Success is `200` with `{interaction_id, agent_id, resource, status: pending, created_at, expires_at}` only. With `Accept: text/html` the same endpoint serves no-JS browser pages instead (same lookup statuses; pages carry no `<script>` and work under `script-src 'none'`): without a session a `401` sign-in page with a plain `POST` form to `/person-token/interaction/signin` that `303` redirects to the validated same-host `return_to`, with a session a `200` consent page showing the agent, resource, interaction id and expiry with plain approve/deny forms posting to `/person-token/interaction/decide`. After the form decide `303`, the same URL renders the decided completion state (`Approved/Denied ... agent polls GET /person-token/pending/:id ...`) while the JSON contract stays `410 invalid_code` for decided interactions. Credentials travel in the form body only, never in the URL. |
| `POST` | `/person-token/interaction` | Browser-session decision (session required first). The body carries `{code, decision}` where the code normalizes as above (`410 invalid_code` for a bad shape or unknown code) and the decision is exactly `approve` or `deny` (`400 invalid_request` otherwise). A code bound to another session is `403 invalid_code` without touching storage. The decision commits atomically with its audit event: approve answers `200` with `{status: approved, interaction_id, agent_id, resource, expires_at, grant_expires_at}`, deny answers `200` with `{status: denied, interaction_id, agent_id, resource}`. A raced or replayed code is `410 invalid_code`; an interaction that can no longer be decided is `409 interaction_unavailable`. The JSON contract is unchanged; form clients use the distinct `/person-token/interaction/decide` subpath below. |
| `POST` | `/person-token/interaction/signin` | No-JS browser sign-in form endpoint (Person Server host only, CSRF-protected like every other browser-cookie route). Takes `application/x-www-form-urlencoded` `{email, password, return_to}` and authenticates through the shared password-login core with the same host-only session cookie issuance as `POST /api/v1/:realm/auth/password` (`__Host-` prefix, no `Domain`). When the account needs no push approval, success sets the session cookie and `303` redirects to the validated same-host relative `return_to` (fallback `/person-token/interaction`); failures re-render the sign-in page with a generic message at the password API's status without echoing credentials. When the account has an enrolled push device, a valid password instead starts a push challenge with the same `qid_session::push` cores as the JSON password API (`prepare` + delivery) and answers `202` with the `HttpOnly` push binding cookie plus a no-JS approval-pending page (transaction number, expiry, and a plain `POST` form to `/person-token/interaction/signin/push` carrying `{challenge_id, user_id, return_to}` as hidden fields); no session is created until the device approves. Start failures render the generic sign-in failure without enumerating enrollment or delivery state. |
| `POST` | `/person-token/interaction/decide` | No-JS browser consent decision form endpoint (Person Server host only, CSRF-protected). Takes `application/x-www-form-urlencoded` `{code, decision}` and invokes the same decide core as `POST /person-token/interaction` under the same session checks. Success `303` redirects back to `/person-token/interaction?code=...`, which renders the decided completion view; failures render the HTML error page at the JSON handler's status. |
| `POST` | `/person-token/interaction/signin/push` | No-JS push-approval completion form endpoint (Person Server host only, CSRF-protected). Takes `application/x-www-form-urlencoded` `{challenge_id, user_id, return_to}` plus the `HttpOnly` push binding cookie set by the sign-in `202`. It resumes the challenge through the same `complete_password` core and `establish_session` cookie issuance as `POST /api/v1/:realm/auth/password/push/complete`: an approved challenge sets the host-only session cookie, clears the push binding, and `303` redirects to the validated same-host `return_to`; a still-pending challenge re-renders the approval-pending page at `202` with a status line and no session cookie; expired, denied, or already-used challenges render the terminal page (no completion form, no session cookie); unknown challenges, binding mismatches, and realm/user swaps answer the generic `401` HTML error. Hidden fields carry the server-issued `{user_id, challenge_id}` shown only to the credential holder, binding the same browser, user, and challenge as the JSON `{user_id, challenge_id}` body plus binding cookie. Credentials never appear in the URL. |
| `GET` | `/person-token/pending/:id` | Signed agent poll. Verifies the agent signature first, then loads the interaction by id; a missing interaction or one bound to another agent or key is `404 not_found`. Pending interactions report `202` with `Cache-Control: no-store`, `Retry-After: 5` and `{status: pending, expires_at}`; approved ones report `200` with `{status: approved, agent_id, resource, expires_at}` and no token; denied ones report `403` with `{error: denied, status: denied, detail}`; superseded codes are `410 invalid_code`; expired interactions are `408 expired`. |
| `GET` | `/person-token/consents` | Browser-session listing of the user's own grants under the issuer, including revoked and expired rows with their `active` state. |
| `POST` | `/person-token/consents/revoke` | Browser-session revocation (CSRF-protected like every other session route). The body names `{agent_id, agent_key_thumbprint, resource}` with a canonical resource origin. The revocation commits atomically with its audit event; unknown grants are `404 not_found`, success is `200` with `{revoked: true, agent_id, resource}`. |

The user code is 16 Crockford symbols (no `I`, `L`, `O`, `U`) shown grouped as `XXXX-XXXX-XXXX-XXXX`; only the SHA-256 base64url of the domain-separated normalized code (`aauth-person-token-code-v1:{code}`) is stored. Interactions expire at most 600 seconds after creation (also bounded by the enrollment expiry); grants and decisions carry audit events (`aauth.person_token_consent.granted`, `.denied`, `.revoked`). Error bodies are `application/problem+json` (`{error, detail?, status?}`) with `Cache-Control: no-store` on consent responses.

Browser consent on the Person Server host works with no parallel login stack: the session cookie is host-only, so a browser arriving from the main host has no session there and first sees the sign-in page, which logs in on the Person Server host itself through the existing password API and navigates back to the interaction (the post-login target accepts same-host relative paths only; anything absolute or protocol-relative falls back to the interaction URL). When the account requires push, the sign-in instead sends a push approval and shows an approval-pending page with the display-only transaction number; the holder presses its `I have approved` form (a plain `POST` to `/person-token/interaction/signin/push` carrying the server-issued challenge as hidden fields plus the `HttpOnly` push binding cookie) once the device has approved, which then sets the same host-only session cookie and navigates back. The consent page then shows the same fields the JSON lookup returns and decides through the same `POST` endpoint with same-origin `fetch` and JSON bodies, staying under the existing Origin/Referer same-origin CSRF layer (no CSRF tokens exist anywhere in this codebase). After the decision the page says how the token reaches the agent: the agent polls `GET /person-token/pending/:id` and then calls `POST /person-token` to be issued the token; the browser never receives a token.

## Device, workload, SPIFFE

| Method | Path | Notes |
| --- | --- | --- |
| `GET, POST` | `/api/v1/:realm/devices` | List/register devices. |
| `PUT` | `/api/v1/:realm/devices/:device_id/heartbeat` | Device heartbeat. |
| `POST` | `/api/v1/:realm/workload-identities` | Register a workload identity; `201 Created` for a new SPIFFE ID and `200 OK` for one the realm already holds. |
| `GET` | `/api/v1/:realm/workload-identities/:spiffe_id` | Get workload identity. |
| `GET, POST` | `/api/v1/:realm/workload-certificates` | List/issue workload certificates. |
| `POST` | `/api/v1/:realm/workload-certificates/csr` | Issue from a workload-authenticated PKCS#10 request; no private key returned. |
| `POST` | `/api/v1/:realm/workload-certificates/:certificate_id/revoke` | Revoke workload certificate. |
| `GET` | `/api/v1/:realm/spiffe/workload-api/x509-svid` | Fetch X.509-SVID. |
| `GET` | `/api/v1/:realm/spiffe/workload-api/jwt-svid` | Fetch JWT-SVID. |
| `GET` | `/.well-known/spiffe-bundle` | SPIFFE bundle. |

Workload and SPIFFE routes are only merged in the `workload` profile. X.509
issuance uses the target realm's resolved dedicated CA, with no global fallback;
see [CA custody](configuration.md#workload-ca-custody). The existing authenticated
HTTP/JSON SVID fetch generates a client key and returns it with the leaf and the
original CA certificate; only certificate metadata/chain, not that client private
key, is stored. The SPIFFE bundle groups each configured realm's public CA by
the trust domain derived from its issuer; realms sharing a trust domain contribute
all their public CAs. Authentication, expiry and revocation APIs are unchanged.

Lifetime policy comes from the target realm's `protocols.workload` settings;
see [workload lifetimes](configuration.md#workload-lifetimes). JWT-SVID fetch
accepts optional `ttl_seconds`: omission uses `jwt_svid_default_ttl_seconds`,
and requests are clamped to `jwt_svid_min_ttl_seconds` through
`jwt_svid_max_ttl_seconds` (defaults 3600, 0 and 86400 respectively).
Server-generated-key workload certificate requests likewise accept optional
`ttl_seconds`, using `x509_default_ttl_seconds`, `x509_min_ttl_seconds` and
`x509_max_ttl_seconds` (defaults 3600, 60 and 3600).
X.509-SVID fetch and CSR issuance accept no TTL and use the configured X.509
default. Unrepresentable expiry timestamps fail issuance rather than wrapping.
No migration is needed; old configurations preserve these defaults and existing
explicit-zero JWT behavior.

`POST /api/v1/:realm/workload-certificates/csr` accepts only
`{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n"}`.
It requires a registered workload's `qid-workload-api` JWT-SVID for that realm
in `Authorization: Bearer ...`; a provisioning token is not sufficient. qid
verifies PKCS#10 proof of possession and uses only the verified public key.
Subject, SAN, usages and extensions in the request never select identity or
policy. The leaf has the authenticated registered SPIFFE ID as CN and sole URI
SAN, is not a CA, and has digitalSignature and clientAuth usages with the
realm's configured default X.509 lifetime (one hour when omitted). The target
realm's protected CA signs it. IDs are server-generated;
no target, ID or TTL fields are accepted. Success returns `201 Created` with
`{"certificate": ...}` only, including the leaf and original CA chain, never a
private key. The existing server-generated-key endpoint and response are unchanged.

The CSR envelope must contain exactly one `CERTIFICATE REQUEST` PEM block,
with only outer ASCII whitespace and no trailing DER bytes. Malformed input,
invalid signatures, wrong labels and multiple blocks are rejected with a generic
`400 Bad Request`. The decoded JSON string's exact UTF-8 bytes (including outer
whitespace) count toward `protocols.workload.max_csr_bytes` (default 16,384;
zero rejects every CSR request). See [configuration](configuration.md#workload-ca-custody).

Certificate metadata exposes `public_key_sha256`, the lower-case SHA-256 digest
of the leaf SubjectPublicKeyInfo DER, and `x5t_s256`, the leaf DER digest.
CSR issuance also stores `csr_sha256`, the SHA-256 of the exact accepted UTF-8
`csr_pem` bytes; server-generated-key issuance has no CSR digest. New records distinguish both fields. SQL migration adds a separate
nullable CSR digest. A successful store is followed by an audit event attributed
to the authenticated workload, containing the certificate ID and identity/digests,
not CSR content. Listing and revocation use the existing authenticated lifecycle. Revocation is terminal per certificate ID: storing the same ID with `revoked_at` cleared is refused, and reissue uses a fresh ID so revoked certificate history is preserved.
This JSON endpoint remains separate from the opt-in EST resources below; it does
not accept CMS, CRMF, PKCS#12 or delegated credentials.

### Workload-JWT EST subset

This opt-in **qid workload-JWT EST subset is not full RFC 7030**. Enable
`protocols.workload.est` as described in
[configuration](configuration.md#workload-jwt-est-subset), retain JWT/X.509 gates
and CA custody, and require **HTTPS with verified server certificates at the
deployment boundary**. The realm is always the explicit path label, never chosen
from the CSR. Every operation, including CA discovery, requires
`Authorization: Bearer <JWT-SVID>` with audience `qid-workload-api`, that realm's
unambiguous issuer and an exactly registered workload SPIFFE subject. There is
no anonymous bootstrap or provisioning-token alternative.

| Method | Realm-labeled resource | Result |
| --- | --- | --- |
| GET | `/.well-known/est/:realm/cacerts` | Only that realm's configured public CA certificate set (currently its configured CA PEM); no key material. |
| POST | `/.well-known/est/:realm/simpleenroll` | Certificate for the verified CSR key and authenticated workload. |
| POST | `/.well-known/est/:realm/simplereenroll` | Same issuance, requiring an eligible stored predecessor. |

POSTs require exactly one `Content-Type: application/pkcs10` and one
`Content-Transfer-Encoding: base64`, without MIME parameters. Media-type and
transfer-encoding tokens are case-insensitive. The body is standard padded
base64 of one complete DER PKCS#10 request. CRLF folding is limited to 76
characters per line; bare line endings, spaces, invalid alphabet/padding, PEM,
concatenated requests, trailing DER and invalid proof-of-possession signatures
are rejected (400). Unsupported/missing/duplicate MIME headers return 415.
Collection is bounded by `max_csr_bytes` before base64/ASN.1 parsing; oversized or
zero-limit requests return 413. All requested subject/SAN/usages/lifetime claims are ignored, just as
in the JSON CSR API. The authenticated SPIFFE identity and realm policy select
everything except the verified CSR public key.

All successes return **200**, `Content-Type: application/pkcs7-mime;
smime-type=certs-only` and `Content-Transfer-Encoding: base64`. Bodies are MIME
base64 DER with CRLF folds of at most 76 characters and a final CRLF: CMS
degenerate certs-only SignedData with no signerInfos or encapsulated content.
Enrollment returns **only the issued leaf**, not the CA chain, JSON, PEM, raw DER
or a server-generated key. Use authenticated `cacerts` for the CA.

Reenrollment requires at least one stored certificate matching the exact realm,
workload ID and SPIFFE ID, unrevoked, with `not_before <= now < not_after`.
Absent, foreign, revoked, expired or not-yet-valid predecessors are rejected
(401). A new CSR key is permitted (rekey). JWT authentication is **not proof of
possession of the old certificate key**; only the new CSR key's POP is verified.
Reenrollment does not revoke or otherwise change the predecessor or existing
revocation semantics.

Before a successful response qid persists the certificate and appends the workload
attributed audit event (`workload.certificate.est.simpleenroll` or
`workload.certificate.est.simplereenroll`). `csr_sha256` is the SHA-256 of the exact
accepted **DER**, independent of base64 folding, and is separate from the SPKI
and leaf digests. The JSON action still hashes the exact accepted UTF-8 PEM
string. Storage/audit failures return errors, never partial-success payloads;
as with JSON issuance, an audit failure can leave a stored certificate but
cannot return enrollment success.

Omitted operations are bootstrap and client-cert authentication, old-key proof,
TLS channel binding, csrattrs, serverkeygen/server-key delivery and deferred
(enrollment pending/Retry-After) responses. Use the existing JSON APIs unchanged
where their distinct behavior is needed.

One SPIFFE ID names one workload identity in a realm. Registering that SPIFFE
ID again updates the identity that carries it: the identity keeps its ID, and
every field the registration does not state keeps the stored value, so a
registration that states only a description leaves the recorded authorities
alone. An identity ID that belongs to another realm's identity is a conflict,
and the trust domain of a registration must be the
trust domain its SPIFFE ID names. A SPIFFE ID that carries whitespace, a query
or no trust domain is refused wherever it is named.

## IGA and ReBAC

| Method | Path | Notes |
| --- | --- | --- |
| `GET, POST` | `/iga/v1/entitlements` | List/upsert entitlement. |
| `DELETE` | `/iga/v1/entitlements/:id` | Delete entitlement. |
| `GET, POST` | `/iga/v1/access-packages` | List/upsert access package. |
| `DELETE` | `/iga/v1/access-packages/:id` | Delete access package. |
| `POST` | `/iga/v1/access-requests` | Create access request using an admin session, or a bearer token with the [configured IGA audience and scope](configuration.md#iga-self-service-bearer-permission). |
| `POST` | `/iga/v1/access-requests/approvals/validate` | Validate approvals. |
| `GET` | `/iga/v1/access-grants` | List access grants. |
| `POST` | `/iga/v1/access-grants/:id/revoke` | Revoke grant. |
| `GET, POST` | `/iga/v1/jit-privileges` | List/issue JIT privilege. |
| `POST` | `/iga/v1/jit-privileges/:id/revoke` | Revoke JIT privilege. |
| `GET, POST` | `/iga/v1/access-reviews` | Create access review from stored grants and findings; caller evidence fields are ignored. |
| `POST` | `/iga/v1/access-reviews/:id/close` | Close access review. |
| `GET, POST` | `/iga/v1/access-reviews/:id/decisions` | List/create review decisions. |
| `GET, POST` | `/iga/v1/certifications` | List/create certifications. |
| `GET` | `/iga/v1/findings` | List findings. |
| `POST` | `/iga/v1/findings/detect` | Detect SoD conflicts among unrevoked, unexpired grants, including future-dated assignments. |
| `POST` | `/iga/v1/findings/:id/resolve` | Resolve finding. |
| `GET` | `/iga/v1/evidence` | Export IGA evidence. |
| `POST` | `/iga/v1/rebac/check` | ReBAC check. |
| `POST` | `/iga/v1/rebac/expand` | ReBAC expand. |
| `POST` | `/iga/v1/rebac/tuples` | Write tuples. |
| `POST` | `/iga/v1/rebac/tuples/delete` | Delete tuples. |
| `POST` | `/iga/v1/rebac/tuples/read` | Read tuples. |

ReBAC routes prefix both `namespace` and `subject_namespace` with the tenant
from the authenticated admin session. Policy ReBAC uses the same prefix from
the realm's stored tenant binding; realms configured without an explicit
tenant use the binding established at startup (normally `default`). A missing
stored binding fails policy resolution rather than falling back to the realm
ID or configuration.

ReBAC Expand returns the complete path-expanded `tree`, never a truncated tree
or shared-node references. It has separate raw-tuple and response-byte budgets:
`iga.rebac.expand_max_tuples` defaults to 10,000 tuples across distinct reachable
groups, while `iga.rebac.expand_max_response_bytes` defaults to 2 MiB for the
complete compact JSON response. Exceeding the tuple budget returns HTTP 413 with
`{"error":"expand_too_many_tuples","limit_tuples":10000}`; exceeding the
response-byte budget returns HTTP 413 with
`{"error":"expand_response_too_large","limit_bytes":2097152}`. Each error
reports the configured limit and returns no partial tree. The tuple count is not
a hard byte-memory ceiling because tuple fields are not size-limited. See
[configuration](configuration.md#rebac-expand-resource-budgets).

## Directory, risk, SSF, VC

`POST /ssf/stream` and its realm variant accept an optional boolean
`outbound_transmission`, returned in each stream representation. Omitting it
sets it to `false`, even when replacing a stream: inbound SET verification
still applies, but the stream receives no fan-out. To receive CAEP
`session-revoked` events, request that event, set `outbound_transmission` to
`true` and supply an HTTPS delivery URL. SCIM subscriptions are separate.

Directory provider list/detail routes require the `x-qid-admin-session-id`
header and a valid admin elevation with an allowed directory/admin role. The
requested realm must be specified when multiple realms are configured, and it
must be bound to the administrator's tenant. These routes expose configuration
only; periodic scheduling remains external, and an operator-owned scheduler
can read the same deployment configuration used by `qid-worker` rather than
requiring an admin API session.

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/directory/v1/providers` | List directory providers, including disabled bindings, `enabled`/`syncable` flags, and supported types. |
| `GET` | `/directory/v1/providers/:id` | Read provider configuration (`404` for unknown IDs). |
| `PATCH` | `/directory/v1/providers/:id` | Unsupported (`501` for configured providers, `404` for unknown IDs); no provider status is asserted or changed. |
| `POST` | `/directory/v1/providers/:id/sync` | Unsupported over HTTP (`501` for configured providers, `404` for unknown IDs); no job is scheduled. Use the one-shot `qid-worker directory-sync --realm <realm> --provider-id <id>` for LDAP/AD/CSV; periodic scheduling is deployment-owned and invokes the worker with the deployed QID configuration. |
| `GET` | `/directory/v1/providers/:id/sync/status` | Unsupported (`501` for configured providers, `404` for unknown IDs); the HTTP API does not track sync-job state. |
| `POST` | `/directory/v1/providers/:id/hr` | Synchronous ordered HR batch for an enabled configured webhook binding; see below. |
| `POST` | `/risk/v1/evaluate` | Evaluate risk. |
| `GET` | `/.well-known/ssf-configuration` | SSF config. |
| `GET` | `/realms/:realm/.well-known/ssf-configuration` | Realm SSF config. |
| `GET, POST` | `/ssf/stream` | List/create SSF streams. |
| `GET, POST` | `/realms/:realm/ssf/stream` | Realm stream operations. |
| `GET, DELETE` | `/ssf/stream/:stream_id` | Get/delete SSF stream. |
| `GET, DELETE` | `/realms/:realm/ssf/stream/:stream_id` | Realm get/delete SSF stream. |
| `POST` | `/ssf/events` | Receive SSF event. |
| `POST` | `/realms/:realm/ssf/events` | Realm SSF event. |
| `GET` | `/.well-known/openid-credential-issuer` | Metadata when the sole configured VC issuer has no path; `400` if absent, ambiguous, or path-scoped. |
| `GET` | `/.well-known/openid-credential-issuer/` | Metadata when the sole issuer identifier has the root slash path. |
| `GET` | `/.well-known/openid-credential-issuer/*path` | Metadata for the VC realm whose exact issuer-derived path matches; `400` if absent or ambiguous. |
| `POST` | `/vc/v1/nonce`, `/vc/v1/nonce/`, `/vc/v1/nonce/*path` | OID4VCI Nonce Endpoint (unauthenticated): mints a single-use `c_nonce` for the VC realm whose exact issuer-derived path matches; `400` if absent, ambiguous, or not a supported `jwt_vc_json` or `dc+sd-jwt` issuer; `429` when that realm's process-local issuance budget is spent. Returns `{c_nonce, c_nonce_expires_in}` with `Cache-Control: no-store`. |
| `GET` | `/vc/v1/types/qid_identity/v1`, `/vc/v1/types/qid_identity/v1/` | SD-JWT VC Type Metadata for `qid_identity_dc_sd_jwt`; served only with a valid HTTPS `server.public_base_url` (otherwise `404`), independent of current signer eligibility. |
| `POST` | `/vc/v1/credential` | Credential endpoint. |
| `GET` | `/vc/v1/status/:credential_id` | Public credential status: revocation and expiry only, no subject or revocation details. |
| `GET` | `/vc/v1/status-list/:realm_id` | Token Status List for the realm (`404` if the realm is unknown or has no VC issuer signer): a signed `statuslist+jwt` (`application/statuslist+jwt`) whose `status_list` claim (`bits: 1`, zlib-compressed LSB-first `lst`) reflects indexed revocations; 5-minute `exp`. Public and unauthenticated, like the per-credential status lookup. |
| `POST` | `/vc/v1/status/:credential_id/revoke` | Revoke credential status (holder-only). |
| `POST` | `/vc/v1/presentation/verify` | Verify presentation. |
| `POST` | `/vc/v1/verifier/request`, `/vc/v1/verifier/request/` | OID4VP verifier request initiation (authenticated; returns `request_uri`, `client_id`, and `state`). |
| `GET` | `/vc/v1/verifier/request/:state` | OID4VP verifier request object (public; serves the stored request object). |
| `POST` | `/vc/v1/verifier/response`, `/vc/v1/verifier/response/` | OID4VP `direct_post` wallet response (returns only a success status, never claims). |
| `GET` | `/vc/v1/verifier/result/:state` | OID4VP verifier result poll (authenticated requester; pending, verified claims, or unavailable). |

VC routes are only merged in the `vc` profile. Metadata identifies the selected
realm's exact configured `issuer`, the shared credential endpoint, and the
existing public `jwks_uri` (a qid metadata extension; the JWKS includes the
selected VC key). The metadata handler selects a realm by the exact OID4VCI
1.0 path-inserted well-known URL derived from its configured issuer, preserving
all path segments and trailing slashes. The deployment must route each issuer
origin to qid without rewriting or normalizing the metadata path; qid does not
fetch external issuer URLs or discover unconfigured keys. Credential issuance
uses the access token's realm and rejects a subject from another realm. Holder
proofs use the realm issuer as their audience, not the shared credential
endpoint's base URL. The metadata retains qid's private `qid_identity_sd_jwt` configuration
(`qid_sd_jwt_vc` format) and,
when the selected realm's current VC issuer signer uses `ES256`, `EdDSA`, or
`RS256`, also advertises the OID4VCI 1.0 `jwt_vc_json` configuration
`qid_identity_jwt_vc_json`. It advertises the opt-in `dc+sd-jwt`
configuration `qid_identity_dc_sd_jwt` only when the same signer is supported
and `server.public_base_url` is a valid HTTPS URL with a host and no
credentials, query, or fragment. The `dc+sd-jwt` entry carries the
configuration-specific top-level `vct` derived by appending
`/vc/v1/types/qid_identity/v1` to the configured base URL (preserving scheme,
port and base path, trimming trailing `/`; HTTP is never rewritten to HTTPS), `scope`
`qid_identity`, `cryptographic_binding_methods_supported: ["jwk"]`, and
`credential_metadata` claim entries for `sub` (mandatory), `email`/`name`
(optional), and `qid_status` (mandatory) with `display` `name`/`locale`.
The private format keeps qid's private
`{format, credential, disclosures}` response envelope; both `jwt_vc_json`
and `dc+sd-jwt` return the standard
`{ "credentials": [{ "credential": "<compact credential>" }] }`
envelope with `Cache-Control: no-store`.

The bounded `jwt_vc_json` request subset uses `credential_configuration_id`
and exactly one `proofs.jwt` `openid4vci-proof+jwt` proof. qid verifies a
public-JWK-bound proof using asymmetric `ES256`, `EdDSA`, or `RS256`, with the
realm issuer as `aud` and a required single-use proof `nonce`; unsupported
request, JOSE, or JWK parameters fail closed. There is no batching or
credential-response encryption.

Metadata advertises a stable per-issuer `nonce_endpoint` when the realm's
current signer supports `jwt_vc_json`; the `dc+sd-jwt` configuration has the
additional HTTPS-base requirement above. The endpoint is unauthenticated per OID4VCI:
`POST` to the advertised path returns `{ "c_nonce": "<unpredictable>",
"c_nonce_expires_in": 300 }` with `Cache-Control: no-store`. Admission
against the realm's issuance budget
(`protocols.vc.nonce_rate_limit_max_attempts`,
`protocols.vc.nonce_rate_limit_window_seconds`; `5000` per `300` seconds
by default) runs before the server generates a nonce or writes to the
shared cache, so a denied request allocates nothing; denial is HTTP `429`
with a generic message. The budget key is the configured realm alone (no
`X-Forwarded-For` or client-IP derivation), and the budget is process-local.
The wallet presents the issued value as the proof `nonce`. The server
consumes it atomically from the shared cache after proof
signature/audience/time validation and before any credential/status write;
missing, expired, oversized, replayed, or cross-issuer values fail closed
with `invalid_request`, and cache failures fail closed without issuing a
credential. Nonce TTL and atomic take/replay semantics are unchanged. In
multi-instance deployments cross-process replay protection depends on the
configured shared Redis rather than process-local memory cache. The W3C VC JWT uses an issuer-scoped `credentialSubject.id` that
equals JWT `sub`, holder binding, and an issuer-controlled qid status
reference; status is qid-specific, not an OAuth Token Status List. The
optional `claims` selector on the `jwt_vc_json` request is a qid extension,
not an OID4VCI request field, and standard issuance lifetime is the lesser
of 3600 seconds and the realm's configured VC maximum.

The opt-in `dc+sd-jwt` request is identified by
`credential_configuration_id: qid_identity_dc_sd_jwt` and is advertised and
issued only with a valid HTTPS `server.public_base_url`. An HTTP base is never
rewritten: qid retains the private and `jwt_vc_json` formats, omits this
configuration from issuer metadata, and returns `404` for Type Metadata. The
request carries exactly one `proofs.jwt` `openid4vci-proof+jwt` proof; there
is no `claims` member (any `claims` or
other unsupported member is rejected fail-closed). Proof verification matches
`jwt_vc_json` (public-JWK-bound `ES256`/`EdDSA`/`RS256`, realm issuer `aud`,
issuance-window `iat`, single-use `c_nonce`, no batching or
credential-response encryption). The issued compact credential is
`<issuer-jwt>~<disclosure>~...~` with `typ: dc+sd-jwt`, deployment-specific
`vct`, RFC 9901 `_sd` digests (`_sd_alg: sha-256`), holder-bound `cnf.jwk`
(public members plus `kid` only when supplied), always-disclosed mandatory
`sub` alongside each available optional `email`/`name`, and a qid-specific
`qid_status` pointer (`credential_id` plus `status_endpoint`) and a draft Token Status List `status` claim (`status_list` with the credential's per-issuer `idx` and the `GET /vc/v1/status-list/:realm_id` URI); the issuer JWT
carries no `sub` in the clear and no key-binding JWT is attached at issuance.
The same `vct` is served as JSON at
`GET /vc/v1/types/qid_identity/v1` (draft-28 entries with `path`/`sd`/
`mandatory`/`display` `label`/`locale`); this Type Metadata route requires a
valid HTTPS `server.public_base_url` but does not depend on current signer
eligibility. Small placeholder shapes
(placeholders only, not usable tokens):

```json
{
  "credential_configuration_id": "qid_identity_dc_sd_jwt",
  "proofs": { "jwt": ["<openid4vci-proof+jwt carrying c_nonce>"] }
}
```

```json
{ "credentials": [{ "credential": "<issuer-jwt>~<disclosure>~...~" }] }
```

Credentials in the private `qid_identity_sd_jwt` and `dc+sd-jwt` formats
also carry the Token Status List `status` claim described above, and
revocation through `POST /vc/v1/status/:credential_id/revoke` flips the
corresponding bit in the signed list served at
`GET /vc/v1/status-list/:realm_id`. Every stored credential has an issuer-local
slot; use the signed credential's own status reference for verification. This bounded
implementation does not claim full OID4VCI, OID4VP, or HAIP conformance, full
Token Status List conformance, or full RFC 9901 or
`draft-ietf-oauth-sd-jwt-vc-28` conformance.

Credential revocation is subject-bound, not issuer-admin: the bearer token's
account subject must equal the credential subject, the token realm must match
the credential realm, and that realm's configured issuer must match the
credential issuer. Authorization
is not rejected solely by OAuth grant type: a client-credentials token uses
its service-account identity, so that grant type does not prevent revocation of
a credential with the same subject if the token also meets the audience, scope,
and sender-constraint checks. No issuer-wide revocation route is exposed.
Issuance requires the exact `protocols.vc.credential_audience` in the decoded
bearer-token audience set; revocation requires `protocols.vc.status_audience`.
These per-realm targets have no implicit default: a missing or blank target,
or an empty or wrong token audience set, returns `401` before mutation.
A matching resource, issuer, scope or holder proof is not a target match.
Both consumers still require `qid_identity` and enforce sender constraints;
public status lookup is unaffected. See [configuration](configuration.md)
for target registration and the VC samples.

### Presentation verification contract

`POST /vc/v1/presentation/verify` checks the configured issuer signature,
credential status, requested disclosures and, for holder-bound credentials,
the signed `presentation_proof` against the caller-supplied `expected_audience`
and `nonce`. These values are expectations only: qid does not create or look up
an authenticated verifier transaction, derive the values from that transaction,
or mark a nonce or transaction consumed. A successful verification therefore
does not establish transaction provenance, freshness or single use by itself.

### OID4VP verifier request initiation

`POST /vc/v1/verifier/request` initiates an opt-in verifier transaction for
the bearer token's realm. It requires the realm's configured verifier
`request_audience` and preserves the token's DPoP/mTLS sender-constraint
checks. It builds a signed request object from the fixed realm verifier
config with fresh `state`/`nonce`, parks the session together with a pending
result record sharing the session TTL, and returns
`{"request_uri": "<base>/<state>", "client_id": "<configured x509_san_dns id>", "state": "<state>"}` with no-store
headers (`Cache-Control: no-store`, `Pragma: no-cache`; `state` preserves
correlation between the initiation response, the request object, and the
result poll). The stored session binds the initiating requester identity
(`realm_id`, OAuth `client_id`, `user_id`) and the request expiry. If the
pending result cannot be parked, the session is removed and no `request_uri`
is returned. `GET /vc/v1/verifier/request/:state` serves the stored request
object (`application/oauth-authz-req+jwt`, no-store) without consuming it,
while its paired result remains pending and after re-checking the session's
realm binding against the enabled verifier config.

Launch the wallet from the initiation fields verbatim: the outer
authorization request carries exactly the returned `client_id` together with
the returned `request_uri`; retrieve the request object by reference only.
Build the wallet URL with a query-parameter encoder rather than string
concatenation, for example:

```rust
let mut wallet_url = url::Url::parse("openid4vp://authorize")?;
wallet_url
    .query_pairs_mut()
    .append_pair("client_id", client_id)
    .append_pair("request_uri", request_uri);
```

The encoder percent-escapes each value as needed. The outer `client_id` must
equal the signed request object's `client_id` (the configured `x509_san_dns`
value); do not substitute the caller's OAuth `client_id`, include `state`, or
append other request parameters. See the [focused OID4VP sample](../config/usecases/08-verifiable-credentials/oid4vp-direct-post-verifier.yaml).

Implemented subset: `request_uri` by reference only (no `request_uri_method`
or inline `request`), single `dc+sd-jwt` DCQL credential with exactly one
presentation, final-profile `direct_post` to the configured `response_uri`
with no redirect and no wallet error handling, and result retrieval only
through the initiating requester's authenticated result poll. Presentation
Exchange, `openid4vp://` redirect responses, alternate client-id schemes,
and full OID4VP/HAIP conformance are out of scope.

### OID4VP verifier response

`POST /vc/v1/verifier/response` consumes the wallet `direct_post` response for
a session created through the opt-in verifier request flow. The body is
`application/x-www-form-urlencoded` with `state` and `vp_token`; unrecognized
response parameters are ignored as required by OID4VP 1.0. For
this profile's single-credential DCQL query, `vp_token` is the JSON object
`{"qid_identity": ["<presentation>"]}`. The DCQL value is an array with
exactly one presentation because the query does not enable `multiple`. A
wallet error response is not handled in this subset; bare-string `vp_token`
and unknown or extra DCQL query results fail closed, and
the configured `max_presentation_bytes` bounds the whole body. The handler
reads a non-consuming session snapshot keyed by `state`, re-checks the stored
session (including its requester binding and request expiry) against the
verifier realm config, and verifies the presentation with the trusted issuer
realm key, the persistent status record, the session client audience and
nonce, and the configured freshness policy. It then atomically commits the
verified result (or a sanitized failure marker) only if both the session and
its exact pending result are still live; this is the single-use point, so a
cache error before commit leaves the transaction retryable and concurrent or
replayed responses cannot overwrite a finalized result. Both final outcomes
use a remaining TTL no later than the original request `exp`, so the session
lifetime is never extended. Parsing, size and missing-session errors before
verification do not consume the transaction.
Success returns `200` with only a small success status (`{"status": "ok"}`)
and no-store headers, never claims; there is no redirect. Failures keep their
OAuth error code and status and never echo the state, the presentation, or
claim values. The raw presentation is held in memory only: it is never
logged or persisted.

### OID4VP verifier result

`GET /vc/v1/verifier/result/:state` lets the initiating requester retrieve
the transaction outcome. It requires a bearer token from the same `realm_id`,
OAuth `client_id` and `user_id` that initiated the request, the same
configured verifier `request_audience`, and the same DPoP/mTLS
sender-constraint checks as request initiation. Reads are non-consuming, so
repeated polls may retry safely until expiry, while wallet processing stays
single-use through the atomic result/session commit. `202` with `{"status": "pending"}` means
the wallet has not responded yet; `200` with
`{"verified_claims": {...}}` carries only the requested verified claims with
no-store headers; missing, expired or failed transactions return a generic
unavailable response without claims, presentation material or binding
details.

The calling verifier must obtain the exact audience from its authenticated
transaction context, preserving the complete protocol-defined verifier
identifier (including path or URI components where required), and bind it and
a fresh, unpredictable nonce to one pending transaction. It must enforce
expiry, cancellation, single use and replay prevention before acting on the
result; do not derive expected values from the presented proof or other
caller-controlled input. This route is a qid-private verification API, not an
OID4VP request endpoint or transaction lifecycle.

### Inbound HR lifecycle batches

`POST /directory/v1/providers/:id/hr?realm=<realm>` requires
`x-qid-admin-session-id`, the existing administrator step-up/elevation policy,
and one of `tenant.owner`, `realm.admin`, `directory.admin`, or `security.admin`.
The realm selector follows the directory routes: it may be omitted only for a
single configured realm. Its configured `tenant_id` must match the session's
administrator and elevation tenant. A path/query identifier selects a resource,
never authorizes it. Directory and selected provider must both be enabled,
and the provider type must be `webhook`. There is no unauthenticated fallback,
new secret, pull job or deployment-exposure setting.

The body must use `Content-Type: application/json` (optional parameters such as
`charset` are accepted) and is a strict JSON object (not an array), with only
`sequence` and `records`; each record is an object with only the fields shown
below. Unknown fields, including caller-supplied realm/tenant/provider authority,
are rejected.
Required nonblank record fields are `external_id` and `user_name`; `event` is
also required and is `joiner`, `mover`, or `leaver`. The four other fields are
optional strings or null. On movers, absent/null department and manager clear
those stored values; joiner/leaver absent department/manager preserve them.
Joiner and mover absent email/display-name clear those projections; leavers
preserve them. HR target lookup matches raw external ID uniquely within the
realm, including provider-owned users; duplicates/ambiguity are never resolved
by choosing a first match.

```json
{
  "sequence": 1,
  "records": [{
    "external_id": "employee-example",
    "user_name": "worker@example.com",
    "event": "joiner",
    "email": "worker@example.com",
    "display_name": "Example Worker",
    "department": "Research",
    "manager_external_id": null
  }]
}
```

The sequence is a positive integer in 1..=9,223,372,036,854,775,807, contiguous
per `(realm_id, provider_id)`, starting at 1. Empty batches are allowed and
advance the sequence. The source **must send batches in order**. On a timeout,
connection failure or uncertain response, retry the **identical sequence and
exact request bytes**, including whitespace and field ordering; qid hashes the
accepted bytes with SHA-256, not a normalized JSON representation.

- Next contiguous sequence: fully preflight, revalidate targeted expected users
  at backend serialization, and commit all user mutations and the receipt together.
- Latest sequence plus identical bytes: `200` with the stored summary and
  `replayed: true`, with no user or receipt writes.
- Latest sequence with different bytes, any gap, zero/out-of-range or stale
  sequence: `409`, no effects. An old joiner cannot reactivate a user after a
  later leaver by replaying its old sequence.
- Duplicate external IDs in a batch, ambiguous realm targets, missing leaver
  targets, username collisions or targets changed since planning also produce
  `409`, with no batch effects or sequence advance.

Only the latest successful sequence, request digest and non-PII counters are
retained per binding; older response history is not retained. Provider IDs must
remain stable and **must not be reused for a different source**. A successful
response contains no employee identifiers, names, emails or record results:

```json
{"sequence":1,"created":1,"updated":0,"deprovisioned":0,"replayed":false}
```

Both file and SQL backends commit atomically. File imports persist a candidate
under the save/state locks before publishing it in memory, even with interval
flushing; once started they finish despite request cancellation. SQL uses one
transaction with a guarded sequence advance and serialized target revalidation.
This is **durable ordered idempotency for this binding**, not exactly-once across
network or external effects. The route does not perform external provisioning.

Failure responses contain no record values. A non-`application/json` content
type returns `415`; invalid JSON/shape/unknown fields or blank required
`external_id`/`user_name` return `400`; byte or record ceilings return `413`
before preflight. Missing or
ineligible administrator sessions/tenant bindings return `401`; unknown configured
realm/provider returns `404`; a disabled directory/provider or non-webhook type
returns `403`. No import has started for these failures. `409` means no effects
from this attempt. Storage/connection/commit uncertainty returns `503` instructing
an identical retry; it does **not** claim rollback or commit. If the response is
lost, retry identically regardless of whether the caller saw a status. Do not
change the body/sequence to work around an uncertain outcome. Limits and their
bounded defaults are documented in [configuration](configuration.md#inbound-hr-webhook-bindings).

### Device and CIBA resource binding

Device authorization and CIBA initiation accept one optional RFC 8707 `resource`
form parameter. With OAuth resource servers configured, a registered target is
required and the requested scopes must fit its configured ceiling. Initiation
validates that authorization context without pretending to possess a sender
proof. CIBA initiation accepts `client_secret_post` clients and verifies the secret
immediately. The durable grant records the exact resource, resolved API audience
and scopes before the user decides. The device verification page displays that
stored resource alongside the scopes and offers both Approve and Deny. The CIBA
decision context serves the same stored `client_id`, `scopes`, `resource`, and
resolved `audience` read-only at `GET <backchannel_authentication>/approve?auth_req_id=...`:
it requires the same live browser session whose user and realm match the grant's
bound user/realm, rejects missing, expired, or consumed grants without revealing
the context to another user, and never changes the grant. It also returns the
optional `binding_message` stored from CIBA initiation when one was supplied, so
the user can compare the client's anti-phishing message with the request; the
field is omitted when no message was stored. The device decision POSTs accept
`{"user_code":"...","grant_id":"..."}` from the verification page. The opaque
`grant_id` binds the decision to the displayed request, even if the short user
code is later reused. The CIBA decision POSTs accept
`{"auth_req_id":"...","user_id":"..."}`. Both require the matching live
browser session in the grant's realm, and the CIBA `user_id` must match its bound
login hint. Approval and denial are mutually exclusive terminal decisions, and
subsequent attempts are refused.

In CIBA Ping mode, initiation requires the registered `backchannel_client_notification_endpoint` and a `client_notification_token` form parameter. qid validates RFC 6750 bearer-token syntax and the 1024-character limit, stores the credential only with the pending grant, then sends it as `Authorization: Bearer ...` when the user approves or denies. The notification is asynchronous, uses the realm's `ciba_notification` destination policy, and never follows redirects; after denial, token polling returns HTTP 400 with `error: access_denied`. Poll mode does not require this parameter. Device and CIBA token polls likewise return HTTP 400 with `error: access_denied` after an authenticated user denial.

Token polling may omit `resource` and `audience` or repeat the stored target and
resolved audience, but cannot replace them. An optional `scope` may only narrow
the approved scopes. Before consuming an approved grant, qid revalidates the
current target registration, its audience and scope ceiling, and the token
endpoint's verified sender proof when the target requires one. A refused target,
scope or proof request leaves the grant unconsumed. Access tokens and refresh
families retain this target context; CIBA ID tokens still address the client.
Without resource servers and without a target, both flows retain the client-
audience fallback. Old durable records default to empty target context and
cannot bypass a subsequently configured resource-server policy.
