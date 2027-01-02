# Security Notes

qid is fail-closed by default because it sits on identity, token, policy, and PEP decision boundaries. It must not become a data plane, and it must not trust a data plane's request body merely because the body names a realm, audience, route, or capability.

## Boundary Model

| Boundary | qid requirement |
| --- | --- |
| Browser/client to qid | exact issuer, redirect, state/nonce, PKCE, CSRF, host-only `__Host-` secure session cookie, WebAuthn origin/RP ID validation. |
| Service/client to qid | client authentication, audience/resource validation, sender constraint where required, replay protection. |
| IdP/federation to qid | signature, issuer, audience, destination/recipient, conditions, replay, and metadata trust validation. |
| PEP to qid | credential-bound registration, audience, replay, capability, schema, and fail-closed validation. |
| qid to PEP | short-lived signed assertions or signed decision responses where configured, minimal PII, scoped audience. |

## Inbound OIDC identity broker

Inbound OIDC/social code callbacks use the upstream provider to authenticate a
person, not to broker upstream API authority to qid clients. qid verifies the
provider's ID token when present; otherwise it uses the access token to fetch
UserInfo. It maps the resulting trusted claims to a local identity and does not
persist or return the provider's access or refresh tokens. Any tokens qid issues
to its own clients follow qid's authorization and policy controls. Upstream
provider consent is not authorization for a qid client to call that provider's
APIs.

## Server-fetched client callbacks

Backchannel logout and CIBA ping use independent, per-realm exact-origin allowlists
under `client_callback_destinations` (see [Configuration](configuration.md#client-callback-destinations)).
Omission or an empty list denies every destination. DCR checks both callback fields
on create and update, even for disabled features, and dispatch rechecks authorization
for callback recipients immediately before POST. Destination denial sends no
request, but local logout completion and the recorded CIBA decision still succeed.
OIDC logout notifies only client registrations with a token family bound to that
browser session. Back-channel `sub` is the exact public or pairwise subject issued
to that client; the browser-session identifier is never exposed as `sid`. Front-
channel notifications include only the issuer because qid does not issue an RP
session identifier in ID tokens. OIDC callback intents are persisted atomically
with session revocation and retried asynchronously within the original five-minute
token lifetime. When adding a callback batch would exceed the per-realm queue
limit, qid still commits local session revocation but queues none of that batch
and returns a warning response describing the degraded remote delivery. Persistence
failures return an error; if the commit outcome is ambiguous, any intents that
did commit remain worker-owned rather than being reported as successful.
Remote terminal failures are recorded in warning logs. Redirects are never
followed, even to allowed origins; logout HTTP requests and CIBA requests retain
their five- and ten-second timeouts. CIBA Ping requires a registered notification
endpoint and an RFC 6750 bearer-token `client_notification_token` no longer than
1024 characters. qid keeps that secret only on the pending grant, returns and
clears it on the first successful approval or denial, and removes expired grants through
scheduled `push-cleanup`. Successful device and CIBA decisions are audit-logged with
the realm, client, subject, and outcome; user codes, CIBA request identifiers, and
notification credentials are not logged.

Use trusted HTTPS origins in normal deployments. Nothing infers trust from the
issuer, redirect URIs, tokens, client authentication, localhost, another realm or
the other callback purpose. Explicit HTTP origins, including loopback fixtures,
are insecure deployment opt-ins and authorize only their configured effective port.

This closes the unauthorized direct-target gap with bounded origin-level destination
authorization, **not complete SSRF protection**. It does not restrict paths or queries
on an allowed origin, resolved IP addresses, DNS rebinding, proxies or malicious
handlers at an allowed origin. Operators remain responsible for trusted origin
ownership and network egress controls. Callback warnings contain realm/client IDs,
purpose and bounded reason codes, never submitted URLs or callback payloads.

## Device authorization verification

Submitted RFC 8628 user codes are checked against a process-local, fixed-window
limit keyed by the TCP peer IP. The default is 20 lookups per 300 seconds; invalid
codes count, while the blank entry form does not. qidd uses transport peer metadata
for cleartext and both TLS listeners and does not trust `Forwarded` or
`X-Forwarded-For`. A missing peer address fails closed before code lookup. Device authorization, verification, approval and denial responses use
`Cache-Control: no-store`.

This is a per-process backstop, not a cluster-wide quota or a guarantee across many
addresses, restarts or the grant lifetime. Clients behind shared proxies/NAT share
one peer budget; operators should tune `server.device_verification_user_code_rate_limit`
and, where needed, enforce client-address limits at a trusted edge while restricting
backend access. `no-store` does not remove codes from URLs, browser history or access
logs, so deployments must avoid logging query strings on this route.

## Config Hardening

Config structs reject unknown fields. This prevents misspelled security settings from being silently ignored.

Important validation rules:

- At least one realm is required.
- Realm IDs must be URL-safe path segments.
- OIDC implicit flow and ROPC are rejected.
- Authorization code flow requires PKCE. When OAuth DPoP is enabled, an authorization request may bind its code to a DPoP `dpop_jkt` (direct parameter or PAR `dpop_jkt`/validated `DPoP` proof, §10/§10.1 subset); redemption then requires a token-endpoint DPoP proof with the same key. A missing or mismatched key spends the one-time code and returns generic `invalid_grant`, preserving single-use, PKCE, and client-binding checks. Unbound codes keep existing bearer behavior.
- Multi-realm issuer URLs must match realm-scoped discovery paths.
- Metrics cannot bind to all interfaces.
- Redirect URIs cannot use wildcards or fragments.
- Redirect URIs must use HTTPS except loopback HTTP (localhost, 127.0.0.0/8, ::1). For public clients, authorization may vary only the port of a loopback-IP URI; the literal address, path, and query stay exact.
- SCIM cursor secrets must be at least 32 bytes when SCIM is enabled.
- SCIM event callback allowlists must be hostnames and reject unsafe local/non-routable hosts.
- PEP decisions fail closed by default (`decision.fail_policy: deny`); opt-in `allow` opens only internal/storage evaluation errors after successful PEP authentication, never auth, binding, config, capability, or policy outcomes.
- PEP assertion TTL cannot exceed 300 seconds. Assertions expire no later than the source session (idle or absolute deadline), or the source access token, and the earliest expiry of any included IGA grant. Future-dated grants contribute no roles or entitlements before their start time.

## Authentication

Supported authentication surfaces include password, passkeys/WebAuthn, TOTP, opt-in registered-device push MFA for password login, browser sessions, and refresh token rotation. Refresh-token reuse detection runs only after required DPoP or mTLS sender-binding checks, so a mismatched proof cannot revoke the active token family. Push delivery is notification-only; a current registered-device signature and same-browser completion are required, and no password-only fallback is issued for an account with an active push registration.

Operational guidance:

- Prefer passkeys, especially for admin and high-assurance realms.
- Use `passwordless_only` only with passkeys enabled.
- Tune Argon2id cost per deployment CPU/memory budget.
- Keep lockout enabled for password-backed realms. Password logins also admit against two budgets - the account's `password.max_failed_attempts` and the realm's own `password.max_failed_attempts_per_realm`, both within the lockout window - to bound concurrent credential work. The two axes reserve together in the configured shared cache (one Redis/Valkey budget across replicas, process-local counting when `ops.cache.kind` is `disabled`); a login refused by either spends neither, cache keys hold only SHA-256 hashes of the account and realm material, a shared-cache failure denies, and a successful login refunds exactly the windows it reserved, never a newer one, so both budgets follow the logins that failed and the ones still in flight.

### Breached-password screening

Realm-local `authentication.password.screening` optionally refuses newly
established/changed passwords before hashing or storage (reset, CLI creation,
and dev seeding/replacement). Omission performs no screening or network request.
Configured sources are exact-byte SHA-256 digests and/or an explicitly selected
HTTPS HIBP-compatible range endpoint. Range requests disclose only five uppercase
SHA-1 hex characters, use padding, and never include identity or reset proof;
the endpoint still sees prefix, address and timing. No public service is selected
implicitly. Redirects/automatic retries are disabled; configured transient-error
retries default to zero, with a 250 ms delay and configurable 3000 ms per-attempt
timeout and 1 MiB streamed-body bound by default. Sources/client are snapshotted
per realm context, without background work.

Source failure denies by default with sanitized 503; opt-in `on_unavailable: allow`
permits unavailable sources but never a positive listing. Listings use one generic
400 `password_not_allowed`. Neither condition spends failed-login budget; reset
proof and old credential remain intact on refusal. Login, already verified
progressive rehash, and existing dev users without replacement are never screened.
This is not a claim of list completeness, strong passwords, or anonymous queries.
See [screening configuration and privacy](configuration.md#prospective-password-screening)
for exact digest, response, availability and embedding contracts.

## Admin Operations

`admin.security` defaults toward reason and step-up requirements:

- `require_reason`
- `require_step_up`
- `required_acr`
- `required_amr`
- `max_elevation_seconds`
- `require_approval`
- `max_approval_age_seconds`
- `breakglass_enabled`

The default step-up requirement is WebAuthn ACR `phr` and AMR `webauthn`.
ACR comparison is exact; the elevation must contain at least one configured AMR.
WebAuthn does not claim `hwk` or `passkey` as AMR. `webauthn` is a deliberate
AMR extension, and qid does not claim hardware-bound or non-exportable
authenticators without attestation. Password sessions carry
`urn:qid:acr:password` / `pwd`; TOTP-only sessions carry
`urn:qid:acr:totp` / `totp`. Neither meets the phishing-resistant default.
OIDC discovery publishes the issued ACR values `phr`, `urn:qid:acr:password`,
`urn:qid:acr:totp`, `urn:qid:acr:email_magic_link` and `urn:qid:acr:ciba`.
Client-signed jwt-bearer assertions never contribute authentication context to
an issued token. A validated SAML bearer assertion may carry its external SAML
authentication class; it is not a qid-issued ACR and satisfies no qid step-up
or risk predicate.
The TOTP admin sample explicitly selects this lower, TOTP-only assurance; it
is not password-plus-TOTP. These settings do not grant admin membership or
provision an elevation.

Expired elevation rows are reclaimed by the one-shot `qid-worker push-cleanup`
job in bounded batches (expiry is inclusive). Repeated external scheduling bounds
cleanup lag without adding work to elevation issuance. Elevation IDs remain
create-only until reclaimed; cleanup does not remove approvals or browser sessions.

For sensitive deployments, enable approval and keep elevation TTL short.

`admin.security` is the single owner of the administrator authentication requirement: an administrator elevation must carry the required ACR and one of the required AMR methods, and `require_step_up` is on by default. A realm's `authentication.mfa.totp.enabled` states whether the realm offers the TOTP factor and does not restate that requirement.

## Tokens and Clients

Static client validation enforces:

- no weak grants (`implicit`, `password`)
- no secret on public clients
- no `client_credentials` for public clients
- required secrets for confidential secret-based auth
- required JWKS for `private_key_jwt`
- required certificate thumbprints for mTLS

FAPI and high-assurance profiles require sender-constrained resource servers and stronger client authentication surfaces.

When `server.tls.client_ca` is configured, rustls/webpki performs native client certificate path validation before OAuth sees the leaf thumbprint. Optional configured CRLs are checked by the same verifier; ambiguous sets with multiple CRLs from one issuer are rejected because rustls-webpki selects the first applicable CRL. Replace an issuer's CRL atomically during rotation rather than overlapping revisions. qid never trusts a caller-supplied client certificate header; the TLS peer thumbprint is passed through a process-local authenticated metadata boundary. Deployments that terminate mTLS at a PEP must use a registered PEP assertion bound to the reported thumbprint.

## Verifiable Credentials

VC issuance and revocation share the bearer-audience/scope/sender-binding
gate: issuance requires the exact `protocols.vc.credential_audience` in the
decoded bearer-token audience set, revocation requires
`protocols.vc.status_audience`; both require the `qid_identity` scope, a
matching token realm/subject/issuer binding, and holder ownership for
revocation. Sender binding is enforced only when the decoded token carries a
`cnf` (DPoP `jkt` or mTLS `x5t#S256`): the `POST /vc/v1/credential` and
revoke paths then require the matching DPoP proof or mTLS thumbprint. Plain
bearer tokens without `cnf` are not required to present a sender proof; not
all tokens must be sender-constrained.

Holder-proof replay is bounded by the OID4VCI `c_nonce`: the wallet presents
the single-use value minted by the unauthenticated nonce endpoint as the
proof `nonce`, and the server verifies proof signature/audience/time first,
then consumes the nonce atomically from the shared cache before any
credential/status write. Missing, expired, oversized, replayed, or
cross-issuer values fail closed with `invalid_request`, and cache failures
fail closed without issuing. Nonce issuance admission is process-local per
realm (`5000` per `300s` by default) while cross-process single-use replay
protection depends on the configured shared cache (Redis/Valkey).

## Shared Cache Security

Multi-instance deployments must configure `ops.cache.kind: redis` or `valkey` with a shared endpoint. Process-local memory is not sufficient for replay detection or cross-instance revocation visibility.

Failure behavior is intentionally split by security impact:

- DPoP JTI and JWT assertion replay recording fails closed when the shared cache cannot perform atomic insert-if-absent.
- PEP decision cache failures are treated as misses and fall back to policy evaluation.
- Proxy assertion issuance and captive portal binding read browser sessions from the repository on every request. They do not accept cached credentials after revocation.

## HTTP Layers

`qidd` installs:

- request ID middleware
- request metrics
- CSRF protection (strict for session operations; non-cookie OAuth routes exempt)
- Content Security Policy
- TLS 0-RTT rejection
- HSTS
- standard security headers
- configured CORS

CSRF checks reject state-changing requests with cross-site `Origin`/`Referer`/`Sec-Fetch-Site` signals. They also reject a protected mutation carrying any configured realm browser-session cookie when all three provenance headers are absent; requests without a configured browser-session cookie may omit browser metadata, preserving non-browser machine callers. This prevents absence of browser signals from being treated as proof of same-origin for ambient session credentials. Non-cookie OAuth routes authenticate with client credentials, bearer tokens, DPoP/mTLS proof, or PKCE rather than the session cookie and are exempt by exact configured `server.paths` match: token, introspection, revocation, PAR, device/CIBA initiation, dynamic client registration (including the concrete `/:client_id` instance), and `/oauth2/challenge`. Device/CIBA approval and denial sub-paths (`.../approve` and `.../deny`) and all session, authorize, logout, and admin operations stay fail-closed. A CORS `allowed_origins` entry does not imply CSRF exemption for session routes.
The expected scheme always comes from the configured `server.public_base_url` (invalid or unsupported public URLs fall back to https at config resolution); neither `X-Forwarded-Proto` nor the request URI scheme overrides it. Operators must configure the external scheme (typically `https`) when qid runs behind TLS termination, so cookie-based CSRF checks compare against the scheme browsers use.
The target authority comes from the literal `Host` header, falling back to the request URI authority on native HTTP/2; ingress must preserve the browser-supplied authority unchanged, and forwarded-host headers are not trusted. The configured public URL pins only the expected scheme, not the target host — qid derives the compared authority from each request — so ingress must reject, or never forward, `Host` authorities qid is not configured to serve. Allowlisting authorities at ingress is the operator's trust decision; an authority spoofed or rewritten before it reaches qid becomes the authority CSRF checks compare against.

HTTP Message Signatures can wrap signed OAuth and PEP-facing back-channel routes. Public front-channel and metadata routes stay outside that layer by design. For signed request targets, qid derives origin-form scheme from `server.public_base_url`; an absolute target URI supplies its own scheme and authority. Qid lowercases the scheme and host, omits the scheme's default port, and serializes an empty path as `/`.

## Key Material

Local signing keys are stored in `qid-state/` next to the primary config. Protect this directory with filesystem permissions and backup policy appropriate for signing keys.

Set `QID_KEY_PASSPHRASE` or `crypto.key_passphrase_file` before first startup to store generated local signing keys as encrypted `.pem.enc` files. The file format uses Argon2id-derived AES-256-GCM and keeps `kid`, `alg`, and creation time as explicit metadata.

When a passphrase is configured and a plaintext local PEM already exists, `qidd` migrates it on startup by writing the encrypted `.pem.enc` file and moving the plaintext file to `.bak`. Treat the backup as exposed secret material and remove it only after the encrypted key has been tested and backed up.

AWS KMS ES256 keyrings work when `qidd` is built with the optional
`aws-kms-signer` feature. Startup retrieves the public key, binds it to the
configured JWK, and pins the resolved key ARN; each signature is checked before
qid returns it. Other KMS providers, HSMs, and PKCS#11 transports remain
unsupported. AWS credentials and region come from the AWS SDK configuration,
not qid secrets. See [key material operations](operations.md#key-material) for
permissions, configuration, and rotation behavior.

The job binaries `qid-worker` and `qid-sync` do not issue tokens. With its own
`aws-kms-signer` build feature enabled, `qid-worker` can sign audit evidence
using a dedicated AWS KMS `audit_log` keyring. Its private key never leaves KMS
and its public key does not enter qidd's token JWKS. See
[signed audit archives](operations.md#signed-audit-archives) for offline verification.

Keyring purposes are validated and should be scoped narrowly:

- `oidc_token`
- `saml_assertion`
- `pep_assertion`
- `audit_log`
- `browser_session`
- `other:<name>`

## PEP Trust

PEP registration is security-sensitive because it can influence traffic forwarding, local responses, header injection, inspection/tunnel behavior, and audit outcomes.

Keep these settings:

- `decision.fail_policy: deny` by default; `allow` is a narrow post-auth system-error opt-in, and `edge-pep` always requires `deny`
- low assertion TTL
- unique PEP audience
- explicit capabilities
- `auth.active_method: bearer_jwt` while it is the implemented method
- HTTP Message Signatures for `edge-pep` profile
- replay protection for PEP credentials and assertions

The trusted authentication context for a PEP request comes from the verified credential and qid registration. Body fields such as edge name, realm, route, audience, capability, or provider context are declarations to compare with the authenticated registration. They are not proof by themselves.

qid should return only effects permitted by the registration capabilities. The PEP must still validate mapped effects against its own current mode, phase, local policy, and route constraints. Unsupported, malformed, or inconsistent effects should fail closed atomically.

## Sensitive Data in PEP Inputs

PEP decision requests should normally be header/metadata only:

- Do not send raw request bodies for ordinary authorization.
- Prefer derived identity context over raw tokens or session cookies.
- Header names should be normalized before allowlist checks.
- `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, and assertion-bearing headers are denied by default.
- Any opt-in selected header transfer needs redaction and audit.
- Audit can record transmitted header names, but should not record transmitted values.

If raw credential inspection is needed, model it as a token introspection or session validation contract, not as routine PEP decision input.

## Policy Bundles

For policy bundles:

- Use local files at daemon startup.
- Keep bundle paths relative to the config file where possible.
- Do not rely on remote policy bundle sources at startup; `qidd` rejects them.
- Write only the documented keys and matching field, operator, and value
  shapes. A bundle with an unknown key, field, or operator, or a condition
  whose value does not fit its field's type, is rejected by name so a typo
  cannot leave an allow rule unconditional or silently disable a forbid rule.
- Keep a synced subtree within the search ceiling, 1,000,000 entries unless
  the provider's `max_entries` says otherwise. A larger subtree fails the sync
  with the bound in the error rather than returning a partial result.

## SCIM and Provisioning

SCIM routes require bearer tokens with `scim`, `scim.read`, or `scim.write`.

Write operations require `scim` or `scim.write`; read operations require `scim`
or `scim.read`. All SCIM `/.search` endpoints use POST but remain
read-only, so they require the read scope.

The token must be bound to a configured OAuth resource server that allows SCIM scopes through audience or resource indicators.

For SCIM EventSubscriptions, maintain a tight callback allowlist. Wildcards must be of the form `*.example.com`.

## SAML

Enterprise profile requires:

- SAML enabled.
- signed assertions.
- signed metadata.
- XMLDSig signing key path.
- at least one SP.
- SP signing certificates.

When encrypted assertions are required, SP encryption certificates must be configured.

Inbound SAML federation must validate signatures, issuer, audience, destination/recipient, conditions, subject confirmation expiry, and replay state. Missing or unverifiable trust material is a fail-closed condition.

Inbound `qid-saml` XMLDSig preflight rejects DOCTYPE declarations, XML comments,
duplicate IDs across `ID`/`Id`/`id`/`AssertionID` (including namespaced id aliases),
multiple XMLDSig Signature/SignedInfo/Reference elements, external references,
missing or ambiguous targets, wrong SAML target namespaces/types, wrapping forms,
and a Signature outside its referenced target. The enforced profile is exactly
RSA-SHA256 with RSA keys >=2048 bits or ECDSA-SHA256 with P-256, SHA-256
digest, exclusive C14N SignedInfo, and one local `#ID` reference with
enveloped-signature then exclusive C14N.
SHA-1, HMAC, unknown algorithms and unsupported transforms fail before crypto.

Verification uses bergshamra-dsig 0.9.2 with `trusted_keys_only`,
`strict_verification`, and `require_reference_digests` explicitly enabled. It
loads only the key selected by qid's existing trust/profile logic, with no URL
maps, external resolution or network configuration. Embedded KeyInfo cannot
override that key. The caller-selected RSA SubjectPublicKeyInfo key is parsed
and its modulus size checked before candidate verification; keys below 2048 bits
are rejected. AuthnRequest/LogoutRequest certificate pinning to SP metadata
is unchanged. OAuth SAML bearer grant assertions and token-exchange SAML subject
and actor assertions are verified only with certificates from an enabled realm
`protocols.federation.inbound_providers` entry of `kind: saml`; federation must
also be enabled, and the issuer extracted from the verified Assertion tree must
exactly equal that provider's configured issuer. Missing providers or signing
certificates fail closed. Embedded KeyInfo is never trusted or used as fallback.
Browser ACS selection and verification behavior are unchanged. This trust check
does not broaden Conditions or claim broader RFC 7522 conformance.

For OAuth SAML bearer grants and token-exchange SAML subject and actor tokens,
qid maps the realm ID, verified external issuer, and structured NameID from the
verified Assertion to an opaque deterministic `sub`: its text, effective Format,
and optional NameQualifier, SPNameQualifier, and SPProvidedID. An absent Format
uses the SAML Core §2.2.2 default corrected by [SAML 2.0 Approved Errata 05, E60](https://docs.oasis-open.org/security/saml/v2.0/errata05/os/saml-v2.0-errata05-os.html), `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified`;
other optional attributes retain their exact parsed presence and value. The
versioned, domain-separated, fixed-order JSON tuple uses SHA-256/base64url and
does not depend on assertion IDs, issue/expiry times, signing certificates or
keys, XML serialization, or request path. This v2 mapping changes subjects
issued by the earlier text-only mapping; consumers relying on those values must
plan that change explicitly. This conservative tuple is not a NameID alias or
format-equivalence rule: changing SPProvidedID can split one external principal
into multiple OAuth subjects, and qid performs no alias resolution. The hash is
not a confidentiality guarantee for guessable identifiers. These OAuth token paths do
not invoke the interactive federation broker's account-link or just-in-time
provisioning behavior and perform no account-link/JIT writes. Token-exchange
`act` claims keep the external issuer and apply the same opaque mapping to
the actor, not raw NameID text.

JWT-bearer assertions and JWT subject tokens in token exchange are verified
against the invoking client's registered `jwks` and require signed `iss` to equal
`client_id`. Their opaque deterministic OAuth `sub` is derived from realm ID,
verified JWT `iss`, and exact JWT `sub`. A domain-separated v1 JSON tuple is
hashed with SHA-256/base64url; the mapping does not depend on JWT serialization,
`jti`, signing key, or grant path. Thus the same `(realm, iss, sub)` is stable
across both paths, while identical subject text from different issuers remains
distinct. This replaces the earlier raw-subject output and does not resolve aliases;
the hash is not a confidentiality guarantee for guessable identifiers.

### Federated subject mapping rollout

The new mapping applies when qid processes a JWT or SAML assertion; it does not
rewrite access-token records or token claims issued under the earlier raw-subject
mappings. Access-token subject and actor exchange reads the persisted `user_id`
and preserves it, so an active pre-mapping token can retain its old raw subject
in `sub` or `act.sub`; repeated exchanges can issue further tokens with that
subject. The persisted record has no reliable federation source and mapping
version for safely reconstructing all earlier identities, so qid does not
heuristically rewrite unversioned IDs.

Before relying on the new mapping, stop all old qid instances and revoke all
pre-cutover access tokens, including tokens created by earlier exchanges. If
all of them cannot be revoked, remove `token-exchange` from every client's
`grant_types` and keep it disabled until every pre-cutover access token has
expired or been revoked. Use the outstanding token expirations or the maximum
access-token lifetime that applied before cutover; `access_token_ttl_seconds` is
configurable. This pause prevents further exchanges but does not itself
invalidate old tokens for ordinary resource access. Qid's revocation state is
checked by qid exchange/introspection paths, but a resource server that validates
a JWT offline without consulting qid or its own denylist cannot see that state;
it can continue accepting a revoked token until the token's signed `exp`. For
immediate resource-level cutover, ensure every resource server honors revocation
(e.g. through introspection or a denylist); otherwise wait for all pre-cutover
JWTs to expire before relying on the new mapping at that server. This is a
one-time cutover procedure, not support for legacy subject aliases.

The verifier retains the parsed Uppsala Document and exact candidate-resolved
NodeId internally; raw DOM/node access is crate-private. `qid-saml` bearer claims
are consumed from that verified Assertion tree.
Federation uses `verify_saml_xml_signature_for` with the explicit Reference target
kind and extracts identity claims and replay IDs from the same verified tree via
`VerifiedSamlDocument::assertion_claims`. A signed Response must have exactly one
direct Assertion for claim extraction; an Assertion signature uses that exact
Assertion's issuer, never the unsigned Response issuer. A signed Response's
direct issuer is covered and may be used. Protocol checks on the separate policy
tree require matching Response/Assertion IDs and the relevant issuer. The
unit-returning compatibility verifier has been removed.
The IdP's [AttributeQuery route](http-api.md#attributequery-subset) also consumes
claims from the exact verified AttributeQuery node. It tries only SP signing
certificates registered in the requested realm, never an unsigned Issuer-selected
key or a KeyInfo-supplied key, and then requires the covered Issuer to equal that
SP's entity ID. Its SOAP 1.1 profile rejects wrapping and duplicate/decoy queries.
Both email and ID subject resolution are realm-scoped. Missing and foreign-realm
subjects release no attributes and receive the same UnknownPrincipal status;
failures do not reflect request values or internal error details. Successful
responses place allowlisted attributes inside a subject-bound Assertion using
the exact verified NameID and Format, not an unverified request subject. Both the
SOAP Response and its Assertion remain unsigned; the offline structure tests do
not establish full AttributeQuery conformance or live interoperability.

Outbound signing uses the pinned bergshamra-dsig 0.9.2 signer rather than
qid's removed custom canonicalizer. Its fixed profile uses exclusive C14N,
enveloped signatures and SHA-256 with local PKCS#8 RSA >=2048 or P-256 keys.
`sign_saml_document_with_key` returns the complete signed document, binding the
caller-selected unique unqualified `ID` to the expanded Assertion, Response or
EntityDescriptor name. Outbound IDs use the ASCII NCName subset
`[A-Za-z_][A-Za-z0-9_.-]*`; duplicate ID aliases fail closed. Only the supplied
private key is loaded; no KeyInfo is emitted or trusted. The complete parsed
document retains inherited namespaces. When both signatures are requested,
Assertion is signed first so Response covers the inner signature. In SSO, the
IdP signing key is read once: sign the plaintext Assertion, attempt configured
encryption, then sign the final plaintext-or-encrypted Response. The Response
is never signed before encryption. Required encryption failures still reject
issuance; optional encryption failures retain the signed plaintext Assertion.
When signing is not required, the encryption-only path is unchanged. Metadata's
Signature follows optional Extensions and precedes role descriptors (or is the
first element when Extensions is absent).
The inbound single-signature profile and trust controls above are unchanged.
Offline fixture and production-signer coverage is described in
`qid-saml/tests/fixtures/README.md`; no arbitrary XMLDSig, generic-SP or live-IdP
coverage is claimed.

## Metrics and Audit Exposure

Metrics should stay on loopback:

```yaml
observability:
  metrics:
    listen: "127.0.0.1:9464"
```

Metrics labels must stay low-cardinality and non-sensitive. User IDs, email addresses, raw token values, selected header values, and unbounded raw paths do not belong in labels.

Audit export and verification endpoints are admin surfaces. Treat audit archives and WORM output as sensitive because they can contain operational and identity metadata.

## TLS Backend Policy

qid follows the same primary backend policy as qpx: rustls is the default and security-critical TLS behavior remains in Rust. qid does not dynamically link OpenSSL and does not depend on wolfSSL or GnuTLS. NoxTLS is also excluded because its available licensing is GPL or commercial rather than the workspace's permissive dependency policy.

For its HTTPS listener, `qidd` defaults to `tls-rustls`, using unmodified upstream rustls from crates.io. It retains leaf-only RFC 6066 stapling from an explicitly configured OCSP response; populated non-leaf entries fail closed. Existing certificate-path and configured CRL checks are unchanged.

The operator has approved a qid-owned TLS protocol layer, analogous to qpx-h3 in qpx, as the route for TLS capabilities upstream rustls cannot expose. qid owns handshake and extension handling in that layer while cryptography stays in maintained permissive libraries (hkdf, sha2, aes-gcm, p256); no primitive is reimplemented and no third-party fork is carried. The layer is selected by the non-default `tls-qid` feature (`--no-default-features --features tls-qid`, without `tls-rustls`); rustls remains the compiled default and is selected when both features are enabled, including under `--all-features`. With the qid backend selected, `qidd` serves HTTPS through the implemented `qid-tls` TLS 1.2 listener, and its startup guard returns Ok before configuration is read or listeners open. The listener requires a P-256 server key, does not request or authenticate client certificates, and rejects `client_ca` and `client_crls` when it loads its configuration. At the library level, the `qid-tls` crate's TLS 1.3 protected-record reader is verified against the published RFC 8448 client Finished vector, and its strict TLS 1.2 server handshake parses `status_request_v2`, emits an `ocsp_multi` `CertificateStatus`, and is proven by RFC-derived tests, fuzz targets, and exact-SHA CI interoperability with Bouncy Castle 1.84 accepting two distinct staples. Separately, at exact SHA `826bdeea24585a083af8932716c9ba347c9f95ab`, the `Test / All Features` check (evidence `bae0de8156f247e6a5beb260795305ec`, publication `a414e0d2f718b0f922053a0520621aac4f1b53df69c17a65cac0e8a938a487ff`) passed the listener tests `tls::qid_backend::tests::bctls_listener_receives_two_distinct_staples` and `startup_guard_does_not_block_the_daemon`. The Bouncy Castle two-distinct-staples result is library/handshake interoperability. `qid-tls` also provides a library-level TLS 1.3 client for certificate with external PSK (RFC 9973) using the RFC 9258 importer and raw public keys: at exact SHA `f78f8d381496d67a9f980e4371089b57662dd3ee` (publication `1edbee927e83d9084a3dc43e9d79d7d61260db13cc4c710a6954ae5f0e5a36d8`), the exact-SHA CI run `44535736124` check `Test / wolfSSL TLS-POK Interop` succeeded with `3 passed; 0 failed` (status evidence `50a65cfa970944cea1413263d5f02e83`, log evidence `c2e72ad85f3047c5a60082b56cb1ca6a`). The three cases are a successful TLS 1.3 cert-with-external-PSK handshake against the wolfSSL helper, qid rejecting a wrong pinned server raw public key with `RawPublicKeyMismatch`, and wolfSSL rejecting a wrong imported PSK with binder verification failure (-423 `decrypt_error`). This is library/handshake interoperability with a test helper: there is no TLS-POK server or `qidd` TLS-POK listener, and no product-to-product interoperability claim follows.

RFC 6961 multi-stapling is implemented in `qid-tls`'s TLS 1.2 handshake and served by the opt-in `qidd` listener, which sends configured OCSP responses in certificate-chain order; `qidd`'s default rustls listener still offers only single-response RFC 6066 stapling. For RFC 9966/9973 TLS-POK with external PSKs, the qid-owned layer now implements a library-level TLS 1.3 client using the RFC 9258 importer and raw public keys. Upstream rustls still has no certificate-plus-external-PSK seam and its PSK-only authentication sends no certificate; neither the default rustls backend nor the opt-in TLS 1.2 `tls-qid` listener exposes TLS-POK, and there is no TLS-POK server. The two sit on opposite sides of the TLS version boundary: IANA marks certificate status type 2 (`ocsp_multi`) as reserved for TLS versions prior to 1.3, so RFC 6961 multi-stapling is a TLS 1.2-or-earlier mechanism, whereas the RFC 9973 `tls_cert_with_extern_psk` extension requires TLS 1.3; a conformant backend must negotiate both versions. A wire-format helper is not presented as protocol support: each capability is claimed only after RFC-vector tests, interoperability against an independent TLS implementation in CI, and fuzzing pass.

The `tls-rustls` listener uses the aws-lc-rs provider's default key-exchange group list, which prefers the hybrid `X25519MLKEM768` group. This protects TLS key exchange against a future quantum adversary that records traffic today, but it is a pre-standardization group and does not make the connection post-quantum secure: token and assertion signatures remain ES256/EdDSA, and qid publishes no post-quantum signing key or algorithm. The key-exchange claim depends on rustls at or above the declared workspace floor 0.23.46: earlier clients could be steered to a classical-only group by an unauthenticated ServerHello (GHSA-w44r-93j7-qv28), defeating harvest-now-decrypt-later confidentiality. The statement covers only the rustls listener, which is a server rather than the affected client role; the opt-in `tls-qid` listener negotiates TLS 1.2 ECDHE with a P-256 key and does not claim the hybrid group. Other rustls users must be checked separately before extending it. Any provider switch or explicit `kx_groups` list in the rustls path must state whether it preserves this preference.

Do not introduce a native TLS backend as an implicit fallback. Any future platform-native adapter must be an explicit feature with an independently reviewed use case and must not weaken the certificate-path, revocation, or fail-closed guarantees.

## RSA-OAEP Session-Key Unwrap

The informational CFRG draft `draft-irtf-cfrg-rsa-guidance-10` §7 says OAEP padding is self-verifying and depadding follows the standard algorithm; implicit rejection is for the deprecated RSAES-PKCS-v1_5 scheme only. qid does not claim implicit rejection for OAEP.

qid uses rsa 0.10.0. In that crate, `src/algorithms/oaep.rs::decrypt_inner` discards the first encoded-message octet and compares pHash and the separator with constant-time `crypto-bigint` primitives, with a test covering all 256 first-octet values. `src/private_key.rs` applies base blinding by default when the crate's default `getrandom` feature is enabled. These are source-level observations, not a full timing audit or an exploitability claim.

On rejection, qid derives a deterministic, key- and ciphertext-bound fallback of the requested fixed length, so JWE and SAML callers see one uniform outward failure and downstream authenticated decryption rejects both outcomes alike. This is error normalization at qid's boundary, not primitive-level implicit rejection.

## Dependency and Quality Gates

The baseline gate includes `cargo-deny` and `cargo-audit`. `deny.toml` allows common permissive licenses; `deny.toml` and `.cargo/audit.toml` retain documented advisory exceptions. Review those exceptions periodically.

```sh
cargo run -p xtask -- gate baseline
```
