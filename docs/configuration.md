# Configuration

qid loads YAML or TOML into `qid_core::config::QidConfig`. Configuration is a canonical contract: unknown fields are rejected, profile obligations are explicit, and old aliases are not accepted for convenience.

The configuration model describes qid as an IdP, authorization server, lifecycle service, PDP, and provider-neutral PEP integration point.

## Placeholders

The shipped samples mark the values an operator must supply with a placeholder: either `secret://<name>` or `change-me-<name>`. Both are plain text. qid does not resolve `secret://` references, so a placeholder is sent literally to the service it configures - a directory bind password placeholder is presented to the directory as that literal string - and it must be replaced with the real value before the deployment runs. Some samples ship a literal example value instead of a marker, such as the hex string a shared secret or a cursor secret uses; every sample value is plain text that qid uses as it stands, so such an example value must be replaced with the real value before the deployment runs.

## Loading Order

`QidConfig::from_files` accepts one or more paths.

1. Each file can declare `include`.
2. Includes are resolved relative to the including file.
3. Include cycles are rejected.
4. Earlier files and includes provide defaults.
5. Later files override earlier files.
6. Environment variables with the `QID_` prefix and `__` separators are merged through Figment.

Examples:

```sh
cargo run --bin qidc -- --config config/usecases/01-getting-started/minimal-oidc.yaml check
cargo run --bin qidc -- --config base.yaml --config prod.yaml plan
```

## Top-Level Keys

| Key | Required | Purpose |
| --- | --- | --- |
| `include` | no | Additional YAML/TOML files to merge before the current file. |
| `profile` | no | Deployment profile. Defaults to `oidc`. |
| `server` | yes | Listen address, public URL, TLS, paths, CORS, HTTP Message Signatures. |
| `admin` | no | Admin operation security policy. |
| `iga` | no | Identity governance and ReBAC resource budgets. |
| `storage` | no | Primary repository and cache settings. |
| `crypto` | no | Default signing algorithm and keyrings. |
| `realms` | yes | Realm definitions. At least one realm is required. |
| `observability` | no | Log format and metrics listener. |
| `ops` | no | Ops cache, cluster, declared backup target/version, file-backed protocol-state cleanup, and restore/orchestration interlock. |

## Client callback destinations

Each realm's `client_callback_destinations` authorizes the origins of two
registration-controlled URLs fetched by the server. The policies are independent:
`backchannel_logout` covers `backchannel_logout_uri`; `ciba_notification` covers
`backchannel_client_notification_endpoint`. Omission or `allowed_origins: []`
authorizes **no destination** for that purpose in that realm:

```yaml
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    client_callback_destinations:
      backchannel_logout:
        allowed_origins: []
      ciba_notification:
        allowed_origins: []
```

To enable callbacks, populate only the required policy with exact origins such as
`https://rp.example.com` or `https://rp.example.com:8443`. HTTPS is recommended.
An origin entry must be an absolute HTTP(S) URL with a host, no userinfo, query or
fragment, and no path other than `/`. Ports must be nonzero. Malformed entries,
wildcards, suffix patterns and unknown keys fail configuration loading.

Matching uses parsed scheme, host and effective port, never a URL prefix or host
suffix. `https://rp.example.com` and `https://rp.example.com:443` match;
HTTP, HTTPS and non-default ports are distinct. Callback endpoints may have paths
and queries, but not userinfo, fragments, whitespace or control characters.
Absent optional callback metadata causes neither authorization nor a request.
CIBA Ping mode requires a registered `backchannel_client_notification_endpoint`
and a `client_notification_token` on each initiation request; qid sends the
notification credential as a bearer token and applies this policy again at
send time. Poll mode does not use the callback endpoint.

DCR create and update reject unauthorized callback metadata with HTTP 400
`invalid_client_metadata`, even when the callback feature is disabled. Rejected
updates leave the stored client unchanged. Every outbound callback is authorized
again, including callbacks of pre-existing, imported or administrator-created
clients. A denied callback sends no request and does not prevent local logout
completion or undo CIBA approval. Both senders refuse to follow redirects,
including redirects to another allowed origin.

There is no inferred trust from issuer URLs, `redirect_uris`, tokens, client
authentication, localhost, or another realm or purpose. Explicit HTTP entries are
insecure deployment opt-ins, not a loopback exception. For example, a local test
listener at port 49152 must explicitly authorize `http://127.0.0.1:49152` in its
own purpose's `allowed_origins`; that does not authorize other ports or hosts.

This is bounded, **origin-level destination authorization, not complete SSRF
protection**. It does not constrain resolved IP addresses, DNS rebinding, proxies,
or malicious handlers on an allowed origin. Use trusted callback origins and
appropriate network egress controls; see [Security](security.md).

## ReBAC Expand resource budgets

`iga.rebac.expand_max_response_bytes` is a nonzero integer, default **2,097,152
bytes (2 MiB)**. Set it in YAML/TOML or override it with
`QID_IGA__REBAC__EXPAND_MAX_RESPONSE_BYTES=2097152`.

```yaml
iga:
  rebac:
    expand_max_response_bytes: 2097152
    expand_max_tuples: 10000
```

The limit covers the complete compact UTF-8 JSON `ExpandResponse`, including
its `tree` envelope and JSON string escaping, not headers or transport framing.
A response exactly at the limit succeeds. Larger responses are rejected before
tree materialization with HTTP **413** and JSON
`{"error":"expand_response_too_large","limit_bytes":2097152}` (the configured
limit is reported). There is no partial tree, silent truncation, or shared-node
reference format. Path-expanded trees, cycle leaves and `MAX_DEPTH=10` remain
unchanged. This output budget is separate from the raw tuple-read budget below;
raising it permits larger response allocations and serialization work.

`iga.rebac.expand_max_tuples` is a nonzero integer, default **10,000**; its
environment override is `QID_IGA__REBAC__EXPAND_MAX_TUPLES=10000`. It bounds the
cumulative raw tuples read across distinct reachable groups (shared and cyclic
groups are read once, through the existing depth limit), not the number of
path-expanded output nodes. Exactly the limit succeeds if the response-byte
budget also fits. Each backend read requests at most the remaining allowance
plus one sentinel tuple; overflow returns HTTP **413** with
`{"error":"expand_too_many_tuples","limit_tuples":10000}` and no partial tree.
File clones at most that bounded subset but still scans its stored vector;
SQL applies `LIMIT` in the query. Tuple strings have no size constraint, so this
count bound is **not a hard byte-memory ceiling**, nor does it bound the File
backend's resident store. Neither budget changes Check or tuple-listing APIs.

## IGA self-service bearer permission

Bearer-authenticated `POST /iga/v1/access-requests` (including access-package
requests) requires `realms[].protocols.iga.access_request_audience`. It defaults
to absent: bearer requests are refused with HTTP 401 before evaluation or
persistence. The independent AdminElevation/session path is unchanged.

Configure an exact audience and register it with the dedicated
`qid_iga_access_request` scope in the **same realm's** OAuth resource servers:

```yaml
realms:
  - id: corp
    issuer: https://id.example.com/realms/corp
    protocols:
      iga:
        access_request_audience: api://iga
      oauth:
        resource_servers:
          - audience: api://iga
            resources: [api://iga]
            scopes: [qid_iga_access_request]
```

A configured audience must be nonempty, contain no whitespace or control
characters, and match a resource-server registration allowing that exact
scope; invalid configuration is rejected. Clients must be deliberately allowed
to request this scope and audience through the existing OAuth issuance policy.
For a user token, register the client's redirect URI and allow its
`authorization_code` grant. With an authenticated user browser session, send an
authorization request to the realm's OIDC authorize endpoint with
`response_type=code`, `client_id`, the registered `redirect_uri`,
`resource=api://iga`, `scope=qid_iga_access_request`, `state`, and an S256 PKCE
`code_challenge`/`code_challenge_method`. Redeem the returned code at the token
endpoint with the same client and redirect URI, the PKCE `code_verifier`, and
any required client authentication. The `resources` entry above maps the saved
resource indicator to the `api://iga` access-token audience; registering only
`audience` does not make `resource=api://iga` issuable. This request uses only
the IGA scope; requesting additional scopes (such as `openid`) also requires
allowing them under the applicable resource-server and client issuance policy.

Send the returned **access token**, not an ID token or a client-credentials
token, as `Authorization: Bearer <access_token>` to
`POST /iga/v1/access-requests`, with `subject` equal to the authenticated user's
ID. The decoded token must contain both the exact configured audience and the
exact scope, not merely a matching resource indicator or another IGA-related scope.
Token validity, sender constraints (DPoP/mTLS), subject equality and tenant
matching still apply. This permission creates a request only: entitlement and
access-package policy, approvals and all other IGA routes are unchanged.

## Profiles

`profile` can be one of:

- `oidc`
- `edge-pep`
- `enterprise`
- `fapi`
- `ciam`
- `workload`
- `high-assurance`
- `network-aaa`
- `vc`

Profiles are not marketing labels. They are validation bundles that make a deployment shape fail early when required security or protocol surfaces are missing.

| Profile | Required configuration |
| --- | --- |
| `oidc` | OIDC enabled, authorization code enabled, PKCE required for every realm. |
| `edge-pep` | Server HTTP Message Signatures, at least one enabled PEP registration realm, realm mTLS, required PEP capability effects, and `fail_policy=deny`. |
| `enterprise` | Passkeys, SCIM with a 32+ byte cursor secret, SCIM callback allowlist, SAML with signed assertions and signed XMLDSig metadata, at least one SAML SP, and an enabled LDAPS directory provider with bind credentials and TLS verification. |
| `ciam` | OIDC discovery/userinfo/auth code/PKCE, passkeys, FedCM, consent, progressive profile, identity proofing, privacy dashboard, and inbound federation with enabled provider, domains, account linking, and JIT provisioning. |
| `fapi` | HTTP Message Signatures, PAR, RAR, DPoP, mTLS, private_key_jwt, JARM, required PAR, signed request objects, JWT introspection, and sender-constrained or high-risk resource servers. |
| `vc` | All `fapi` requirements plus a dedicated `issuer_key_ref` for every realm; the deployment serves the qid-private credential issuance, status and presentation-verification routes, plus OID4VCI `jwt_vc_json` (`qid_identity_jwt_vc_json`) and the opt-in `dc+sd-jwt` (`qid_identity_dc_sd_jwt`, draft-28 Type Metadata `vct`) profiles for supported asymmetric issuer signers; `dc+sd-jwt` additionally requires a valid HTTPS `server.public_base_url`. |
| `workload` | SPIFFE Workload API, X.509-SVID, JWT-SVID, short-lived credentials, RATS/EAT, OAuth token exchange, workload CA key reference, mTLS, and private_key_jwt. |
| `network-aaa` | At least one RADIUS authentication transport (UDP or RadSec), EAP and EAP-TLS configuration, CAPPORT session-binding control, CoA and accounting with UDP bind addresses, directory authority with an enabled provider, mTLS, and a 16+ byte shared secret. |
| `high-assurance` | All `fapi` requirements plus a remote KMS/HSM/PKCS#11 keyring declaration, admin approval, admin step-up, a declared backup target, passkeys, mTLS, and passwordless-only realms. Runtime support currently covers AWS KMS ES256 when `aws-kms-signer` is enabled; official qidd release binaries include this feature. |

CAPPORT session-binding control routes are toggled independently of RADIUS. For an OIDC deployment that only needs those control routes under `network_aaa`, use profile `oidc` and set only `realms[].protocols.network_aaa.capport: true`, as in the captive-portal sample; the `network-aaa` profile remains a full AAA profile and continues to require EAP-TLS material. qidd does not serve RFC 8908 status; the enforcement point reports its own observed network-access state.

Under `realms[].protocols.network_aaa`, select one or both authentication transports per realm. `radius: true` enables UDP authentication and requires `radius_authentication_bind`. `radius_tls: true` enables RadSec and requires `radius_tls_bind`, `radius_tls_certificate_path`, `radius_tls_private_key_path`, `radius_tls_client_ca_path`, and `radius_tls_client_fingerprints`. For RadSec-only authentication, leave `radius` false and omit `radius_authentication_bind`; qidd does not open a UDP authentication socket. Accounting still requires its own UDP listener, and UDP CoA is gated by `coa` + `coa_bind`; `coa_tls: true` (requires `radius_tls`) additionally answers CoA/Disconnect over the RadSec listener without opening the UDP CoA listener. `tacacs_plus: true` enables TACACS+ over TCP and requires `tacacs_plus_bind` (a socket address) and the realm `shared_secret`; `tacacs_plus_bind` follows the same bind-address rules as `accounting_bind`. `tacacs_plus_max_priv_lvl` (range 0-15, default 1) caps the `priv-lvl` granted in authorization replies. `tacacs_plus_single_connect_idle_timeout_seconds` (any positive value, default 300) bounds the wait for the next header once single-connect is advertised on the first reply; a timeout closes the connection. `accounting_sink_queue_capacity` (any positive value that fits in `usize`, default 1024; the queue allocates only for records actually enqueued, so the value is a logical length cap, not a preallocation) bounds the shared async accounting sink queue (lines) and `accounting_sink_record_timeout_seconds` (any positive value, default 5) bounds how long each record may wait for the flush before the request fails; both are deployment policy set per realm under `network_aaa`.

`radius_tls_profile` selects the TLS profile for that realm. The default, `rfc6614`, allows TLS 1.2 and 1.3 without negotiating ALPN. The opt-in `radius_v11` implements Experimental RFC 9765 and requires `radius_tls: true`, TLS 1.3, and negotiated ALPN `radius/1.1`; use it only with a peer verified for this profile. qidd closes connections without the required ALPN before reading any RADIUS packet. The RFC 6614 listener additionally processes Accounting-Request packets when `accounting` is enabled, with the same request-authenticator validation as the UDP accounting listener. This RADIUS/1.1 listener processes Access-Request packets, including EAP-TLS, under the same pinned NAS and EAP user policies. It ignores received Message-Authenticator attributes, echoes the request Token in each reply, and sends EAP-TLS MPPE keys as raw key strings protected by TLS. It does not use `shared_secret` or RADIUS packet authenticators. The `network-aaa` deployment still requires `shared_secret` for its UDP accounting and CoA listeners (and for UDP authentication when enabled).

For framed RADIUS/1.1 requests, qidd sends Protocol-Error as defined by [RFC 9765 §6.1](https://www.rfc-editor.org/rfc/rfc9765.html#section-6.1), using the [RFC 5176 §3.5](https://www.rfc-editor.org/rfc/rfc5176.html#section-3.5) Error-Cause values: **404 (Invalid Request)** for malformed or invalid requests that cannot be processed, **405 (Unsupported Service)** for well-formed Accounting-Requests, and **506 (Resources Unavailable)** as the fallback for internal or resource failures, including EAP-TLS processing failures on the server. A valid request denied by access policy still receives Access-Reject. CoA and Status-Server are not served on this listener.

When `protocols.network_aaa.capport` is enabled, `capport_binding_ttl_seconds`
(default 3600) applies if the adapter omits the TTL. In the same section,
`capport_binding_max_ttl_seconds` (default 86400) caps both requested and
default lifetimes. Both settings require positive seconds. The session's
remaining idle and absolute lifetimes always limit the binding.

`radius_udp_duplicate_cache` applies only to UDP authentication. Each realm keeps up to `max_entries: 256` encoded responses in memory for `ttl_seconds: 5` after a response is generated; both settings must be positive and the TTL must fit a monotonic deadline. Once a response is cached, an exact datagram from the same source IP and UDP port receives the original response bytes without rerunning policy or EAP. The oldest response is evicted when the cache is full, and hits do not extend its lifetime. This covers EAP challenges and terminal replies as well as non-EAP replies; a request still in progress has no response to replay yet.

The RadSec `radius_tls_client_fingerprints` setting is a nonempty list defining permitted per-realm RADIUS clients by their NAS certificate leaf. Each fingerprint is the client identity; no IP, User-Name, or EAP Identity mapping is used. Use SHA-256 of each **complete DER leaf certificate**, encoded as exactly 64 hex digits without separators or whitespace (case-insensitive). Duplicates in a realm are rejected, including case variants. The client must pass TLS certificate authentication against `radius_tls_client_ca_path` **and** present a listed leaf. An unlisted client is disconnected before any RADIUS packet is processed, even if the CA trusts it. Add the new leaf pin before rotating the certificate, then remove the old pin and restart with the updated configuration. Pins admit NAS peers, not users; there is no NAS identity fallback to IP address, User-Name, or EAP Identity.

`radius_tls_connection_limits` bounds each realm's persistent RadSec streams. The default `max_connections: 128` counts both TLS handshakes and established streams. When RadSec is enabled the cap must be nonzero, and each timeout must be positive and fit a monotonic deadline.

| Setting | Default (seconds) | What it bounds |
| --- | ---: | --- |
| `handshake_timeout_seconds` | 10 | The TLS handshake, before processing RADIUS packets. |
| `idle_timeout_seconds` | 300 | The wait for the first byte of the next RADIUS header, after authentication or the previous exchange. |
| `frame_timeout_seconds` | 30 | One deadline for the rest of the header and the packet body, starting at the first byte. Progress does not reset it. |
| `write_timeout_seconds` | 30 | Writing and flushing each RADIUS response, starting when the response is ready. |

A timeout closes the connection and frees its slot. Active persistent streams stay open across requests as long as they meet each I/O deadline; there is no total connection lifetime limit or request processing timeout from these settings.

On UDP and RFC 6614 RadSec, every Access-Request needs exactly one valid 16-byte Message-Authenticator computed with the realm's `shared_secret`; RFC 6614 TLS does not replace this check. On those transports, every Access-Accept, Access-Reject, and Access-Challenge includes exactly one first-position Message-Authenticator. When `eap_tls` is enabled, the enabled listeners route EAP-TLS through one bounded per-realm coordinator and reject non-EAP access under the realm's EAP-TLS requirement. When the non-EAP directory branch is used, it trusts the authenticated RADIUS client to assert a listed subject and does not verify User-Password. Neither branch supplies implementations for other EAP methods.

Each EAP challenge rotates the 32-byte State. On a UDP cache miss or over RadSec, the EAP coordinator can replay only the latest matching authenticated request within the original session lifetime. Matching uses the declared packet Length and, for RADIUS/1.1, ignores reserved fields and Message-Authenticator. UDP binds State and replays to the observed source IP and port; RadSec binds them to the authenticated outer TLS leaf fingerprint, including across new TLS connections using the same leaf. They cannot be transferred between different leaves or between UDP and RadSec. The EAP-TLS **user** certificate mapping is separate. MPPE keys are emitted only after the inner TLS exchange and user authorization succeed. UDP and RFC 6614 protect them as specified by RFC 2548.

Whenever `realms[].protocols.network_aaa.eap_tls` is `true`, the server certificate, matching private key and client CA bundle are required (relative paths use the process working directory). Client-certificate revocation and server OCSP stapling are separate explicit policies, with strict defaults:

| Field | Default / contents |
| --- | --- |
| `eap_tls_certificate_path` | Required PEM server certificate chain, leaf first. Include the leaf's issuing CA certificate whenever a staple is configured. |
| `eap_tls_private_key_path` | Required matching unencrypted PEM server private key. |
| `eap_tls_client_ca_path` | Required PEM bundle of client trust anchors. |
| `eap_tls_session_limits` | Shared by UDP and RadSec in each realm: `max_sessions: 256` live exchanges and up to that many additional success receipts, `session_ttl_seconds: 60` from admission (not extended by progress or replays), `max_tls_input_bytes: 262144`, and `max_tls_output_bytes: 262144` per TLS flight. Full EAP frames are limited to 3,992 bytes, reserving room for State, Message-Authenticator and attribute headers in a 4,096-byte RADIUS packet. |
| `eap_tls_client_revocation_mode` | `require_crl` (default) checks every non-anchor certificate and denies unknown status; `disabled` explicitly opts out of client-certificate revocation checks; alternate certificate lifetime controls remain operator-managed. |
| `eap_tls_client_crl_paths` | Under `require_crl`, a nonempty list of PEM CRL bundles or DER CRLs covering the client leaf and every intermediate, with at most one CRL per issuer name. Must be empty under `disabled`. |
| `eap_tls_server_ocsp_mode` | `required` (default) requires a server-leaf staple; `optional` permits no response, which validating peers may reject. |
| `eap_tls_server_ocsp_response_path` | DER-encoded successful Basic OCSP response. `optional` permits omitting the path, not supplying a missing or invalid file. |
| `eap_tls_server_ocsp_freshness.max_validity_seconds` | Maximum interval from `thisUpdate` to `nextUpdate`, in seconds (default `604800`, seven days). |
| `eap_tls_server_ocsp_freshness.clock_skew_seconds` | Allowed future skew for `producedAt` and `thisUpdate`, in seconds (default `300`, five minutes); does not extend `nextUpdate`. |

`qidc check` and daemon preflight load configured material and reject missing or malformed files. An explicitly relaxed policy appears in diagnostics. EAP-TLS configuration is independent of `radius_tls_*` (RadSec) and HTTPS. Client certificate authentication and configured trust roots remain mandatory in every mode; the server permits TLS 1.2 and 1.3 and disables session resumption and tickets. With `require_crl`, handshakes fail if any non-anchor certificate is revoked, lacks an applicable CRL, or has a CRL past `nextUpdate`. Both the EAP-TLS loader and the default HTTPS Rustls client-auth loader reject more than one configured CRL with the same issuer name: rustls-webpki selects the first applicable list, and overlapping CRLs cannot safely be reconciled by file order. Configure one current CRL per issuer and atomically replace it during rotation rather than overlapping old and new lists; a bundle may still contain CRLs from distinct issuers. `disabled` does not perform those revocation checks; configure it only when the deployment accepts its alternate certificate lifecycle.

The loader verifies the leaf's issuer name and signature against a current issuing CA in the configured chain. Issuer and ResponderID name comparisons use exact DER matches. The response must contain exactly one matching CertID (issuer name hash, issuer key hash and leaf serial; SHA-1 or SHA-256) with `Good` status. It must satisfy `thisUpdate <= producedAt < nextUpdate`; `nextUpdate` must be present and still in the future at load time. The issuer or an embedded delegated responder must match the ResponderID and sign the response data using a signature algorithm supported by the TLS provider. If the signing certificate has a KeyUsage extension, it must include `digitalSignature`. A delegated responder must be directly issued by the leaf's issuer, valid at `producedAt` and at load time, have the OCSP signing EKU, and carry a single noncritical `id-pkix-ocsp-nocheck` extension with DER `NULL`; qid does not check delegated responder revocation. This does not validate the full server chain.

Rustls attaches the validated bytes only to the leaf. qid does not fetch or reload OCSP responses: startup logs `ocsp_next_update_unix_seconds`; the resolver checks both wall-clock `nextUpdate` and a monotonic deadline so a backward clock adjustment cannot resume an expired staple. After `nextUpdate`, it logs the expiry once on the first attempted new handshake and refuses new EAP-TLS handshakes; it also fails closed and logs once if system time is unavailable. Existing sessions are not terminated. Provision a replacement and restart qidd with the updated configuration before `nextUpdate`. When EAP-TLS is enabled, qidd loads this configuration before binding the authentication listeners and refuses new EAP-TLS handshakes after the staple expires; existing sessions remain bounded by their configured TTL.

`realms[].protocols.network_aaa.eap_tls_user_mappings` defaults to an empty list (deny all). Each entry pairs `sha256_fingerprint` (64 hex digits, no separators; case-insensitive) with `user_id` (the exact ID of an existing user in that realm). Duplicate fingerprints are invalid within a realm. The EAP-TLS policy on both transports matches only SHA-256 of the complete DER leaf certificate from the authenticated handshake and then checks that the mapped user still exists in that realm; it does not map names, addresses, or other certificates in the chain. Certificate renewal requires updating the mapped SHA-256 fingerprint.

## Workload CA custody

The `workload` profile is opt-in. Each realm's
`protocols.workload.workload_ca_key_ref` must exactly name one `crypto.keyrings`
entry owned by that realm (`realm_id`) with **only** the purpose
`other:workload_ca`. References cannot be shared between realms. The signer must
be `local`, with no remote URI/public JWK, and `crypto.default_alg` must be
`ES256`. A separate deployment-level (`realm_id` absent) `oidc_token` keyring
signs JWTs. CA keys are never published in the deployment JWT JWKS or used as
its primary JWT signer. Sanitized/case-insensitive filename aliases fail startup.
Each realm's `protocols.workload.max_csr_bytes` bounds the exact UTF-8 byte
length of the decoded `csr_pem` JSON string for authenticated JSON PKCS#10 issuance
(including any accepted outer ASCII whitespace). It defaults to **16,384** bytes;
**0** disables acceptance of all CSR requests, without changing server-generated
key issuance. This allows ample room over a measured 473-byte P-256 SPIFFE CSR
while bounding parser input. Configure a different nonnegative byte count when
needed; other HTTP request-body limits still apply. Only one `CERTIFICATE REQUEST`
PEM block with a valid signature and no trailing DER is accepted. See the
[CSR API](http-api.md#device-workload-spiffe) for the registered-identity policy.
This is PKCS#10 only; EST, CMS, CRMF, PKCS#12 and delegated credentials are not
supported by this endpoint.

### Workload-JWT EST subset

`protocols.workload.est` defaults to **false**. Set it to `true` only in a
workload deployment with `jwt_svid: true`, `x509_svid: true`, and the realm's
configured `workload_ca_key_ref`. The existing CA custody requirements still
apply. Missing realm, disabled feature gates, absent resolved CA, or an issuer
shared with another configured realm fail closed (404). Use distinct realm
issuers: JWT-SVID issuer authentication must bind exactly one path realm.

This is a **qid workload-JWT EST subset**, not full RFC 7030. It implements
`GET /.well-known/est/:realm/cacerts`, `POST .../simpleenroll`, and
`POST .../simplereenroll`. All three require an existing registered workload's
`qid-workload-api` JWT-SVID, **including cacerts**. **HTTPS with server certificate
verification is required at the deployment boundary**; do not expose the HTTP
backend publicly. qid's generic HTTP routing does not infer TLS from headers.

For EST, `max_csr_bytes` bounds the entire encoded request body, including base64
padding and CRLF folds, **before collection/decoding/parsing**. Its default is
16,384 bytes; zero rejects enrollments. JSON CSR limits and behavior are unchanged.
See the [wire profile](http-api.md#workload-jwt-est-subset) for MIME and lifecycle
rules. Bootstrap authentication, client-certificate authentication, old-key proof,
TLS channel binding, csrattrs, serverkeygen/server-generated keys, and deferred
enrollment are omitted. No CRMF, PKCS#12 or delegated credentials are introduced.

### Workload lifetimes

Each realm's `protocols.workload` sets issuance policy independently for JWT-SVIDs
and X.509 workload certificates. All values are unsigned seconds:

| Setting | Default |
| --- | ---: |
| `jwt_svid_default_ttl_seconds` | 3600 |
| `jwt_svid_min_ttl_seconds` | 0 |
| `jwt_svid_max_ttl_seconds` | 86400 |
| `x509_default_ttl_seconds` | 3600 |
| `x509_min_ttl_seconds` | 60 |
| `x509_max_ttl_seconds` | 3600 |

Omitted request TTLs use the configured default; requested TTLs are clamped to
that kind's minimum and maximum. X.509 policy covers X.509-SVID fetches,
server-generated-key certificates and CSR issuance (which accepts no TTL and
uses the default). Config load requires a positive default and
`min <= default <= max` for each kind. JWT minimum may be zero, preserving
explicit-zero requests; X.509 minimum must be positive. Neither kind has a
product upper cap: configured maximums are deployment policy. Issuance fails
closed if time addition or the target JWT/certificate timestamp representation
cannot hold the result.

No lifetime-policy migration is needed: omitted settings, including partial
overrides, retain their defaults, so old configurations preserve existing
lifetime behavior.

See the examples in `config/usecases/07-workload-and-device-identity/`.

**Upgrade impact:** older workload configurations without a deployment-level
`oidc_token` keyring could have selected their first (workload-CA) keyring as the
JWT signer. This configuration now requires a separate deployment JWT key and
removes the CA key from JWT JWKS; when upgrading such a deployment, plan the JWT
signing-key/JWKS transition and active-token lifetime before switching. qidd does
not automatically reuse a CA key for JWTs, convert its key purpose, or provide a
legacy verification-key overlap. Workload CA file migration is described below.

Before starting `qidd`, supply `QID_KEY_PASSPHRASE` through the deployment's secret
manager, or set `crypto.key_passphrase_file` to an operator-protected file. The
environment takes precedence. Relative file paths resolve beside the primary
config file; an empty protector is rejected. Do not put passphrases in config
examples, logs, or source control. Restrict access to both the state directory
and the passphrase file and back up the protector separately from encrypted keys.

On a completely fresh state directory, qidd generates one CA key per realm via
the encrypted local keyring path (Argon2id + AES-256-GCM). It writes no raw CA
private PEM or plaintext backup. For a keyring named `mesh-ca`, files are:

- `signing-key-mesh-ca-ES256.pem.enc`: protected private key envelope;
- `signing-key-mesh-ca-ES256.pub.pem`: public key;
- `signing-key-mesh-ca-ES256.pub.ca.pem`: public self-signed CA certificate;
- `signing-key-mesh-ca-ES256.pub.ca.state`: initialization marker that prevents
  accidental regeneration if all CA key/certificate files are later lost.

Keyring names are sanitized for filenames; `default` has the existing special
paths `signing-key.pem.enc`, `signing-key.pub.pem`, and
`signing-key.pub.ca.pem`. Keep the encrypted key and CA certificate together.
On restart, qidd validates envelope reference/algorithm, ES256 key type, public
certificate/key match, certificate validity, critical CA constraints with
pathLen absent or zero, critical keyCertSign usage, and self-signature. New
CAs use pathLen zero; an existing unconstrained self-signed CA can be explicitly
provisioned for continuity. Existing invalid or incomplete
material causes an error, never a replacement CA. The initialization marker
also refuses to generate a CA if all key/certificate files are missing. If both
CA material and marker are lost, qidd cannot distinguish that state loss from a
first startup; restore a protected backup before starting. Deleting CA files or
the marker is not a supported rotation operation. Decrypted CA PEM is retained
in zeroizing process memory, not written to disk. Reusing the same CA key across
realms or a JWT keyring is rejected.

**Existing legacy installations:** finding either `workload-ca.pem` or
`workload-ca-key.pem` stops startup before CA files are read or generated. qidd
does not automatically assign the former deployment-wide CA to a realm, encrypt
it into a new identity, or reissue its certificate. Stop the daemon and retain
both files in a protected backup. An operator must verify the existing ES256 CA
certificate/private-key match, validity, self-signature, critical CA and
keyCertSign constraints (an absent pathLen is accepted for the former qidd CA),
choose its single owning realm, and explicitly
provision that same private key using the existing
`qid_crypto::KeyProtector` /
`PassphraseProtector::seal` encrypted-envelope format (`kid` = exact keyring
name, `alg` = `ES256`) under the configured protector. Preserve the certificate
bytes as that keyring's `.pub.ca.pem` file. There is no automatic migration CLI.
Only after provisioning and backing up the matching pair should the operator
remove the legacy files (and any raw keyring PEM/backup) from the active state
directory, keeping plaintext backups under separate secure custody. Never
share the old CA between realms. Other realms need their own dedicated CA;
introducing those trust anchors requires an explicit deployment trust rollout.
If material is missing or unverifiable, restore it or plan an explicit trust
rotation outside qidd; do not delete files to bypass startup errors.

CA custody serves both the HTTP/JSON SVID API and the opt-in workload-JWT EST
subset above; custody itself is not an enrollment or trust-bootstrap protocol.

## Server and Paths

`server.listen` must be a valid socket address. `server.public_base_url` must be a valid URL.

`server.tls.cert` and `server.tls.key` enable HTTPS on qidd's listener. Without
them, qidd serves plain HTTP; an HTTPS `server.public_base_url` does not encrypt
the listener. Authenticated API requests can carry passwords, bearer tokens, or
cookies, so an HTTP-to-HTTPS redirect cannot protect credentials already sent
over the network. If TLS terminates at a proxy, restrict the plaintext backend
to that trusted proxy and protect the backend network. For authenticated HTTP
APIs, [RFC 10095 (BCP 249)](https://www.rfc-editor.org/rfc/rfc10095.html)
recommends HSTS and HTTPS DNS records. qid emits HSTS when
`server.public_base_url` uses HTTPS (see below), but clients honor it only after
an HTTPS connection; it cannot secure a plaintext listener or a first HTTP
request. HTTPS DNS records are configured by the deployment.

Important subkeys:

- `tls.cert` and `tls.key`: enable TLS in `qidd`.
- `tls.client_ca`: enables optional native client certificate authentication. Every presented client certificate is path-validated to this PEM trust-anchor bundle; requests without a client certificate remain available for public endpoints.
- `tls.client_crls`: optional PEM or DER CRLs enforced by the client certificate path verifier. CRLs require `tls.client_ca`, and unknown revocation status fails closed. A CRL past its `nextUpdate` is expired and fails closed. Configure at most one CRL per issuer name: ambiguous same-issuer sets are rejected independent of file order. Atomically replace a CRL during rotation rather than configuring overlapping revisions; distinct-issuer CRLs remain supported.
- `tls.ocsp_responses`: optional list in server certificate-chain order. Each entry is a path to a non-empty DER OCSP response or `null`; the list cannot exceed the chain length, and omitting it or leaving it empty disables stapling. qid never fetches or substitutes OCSP responses. The default `tls-rustls` listener staples only the leaf via RFC 6066: later entries must be `null`, and populated non-leaf entries fail closed. The opt-in `tls-qid` listener (build with `--no-default-features --features tls-qid`, without `tls-rustls`) instead sends the configured responses in chain order as an RFC 6961 TLS 1.2 `ocsp_multi` multi-response; it requires a P-256 server key and rejects `client_ca` and `client_crls` because it does not authenticate client certificates.
- `http_message_signatures`: enables RFC 9421-style verification around signed back-channel routes.
  With `keys` configured, each signature must supply a `keyid` matching a unique, non-empty `key_id` in the list. Each entry needs exactly one of:
  - `shared_secret`: at least 32 bytes for `alg="hmac-sha256"` (the default when `alg` is omitted).
  - `public_key_jwk`: a JSON **string** containing an Ed25519 public JWK (`OKP`, `Ed25519`, `x`) for `alg="ed25519"` or a P-256 public JWK (`EC`, `P-256`, `x`, `y`) for `alg="ecdsa-p256-sha256"` (the RFC 9421 registered algorithm identifiers). Use base64url coordinates and raw 64-byte signatures (`ecdsa-p256-sha256` uses `R || S`, not DER). The layer parses and validates keys at startup; an unusable public key stops startup with an error naming its `key_id`.

  Without `keys`, configure `http_message_signatures.shared_secret` for HMAC and optionally pin `http_message_signatures.key_id`. This secret is not a fallback for unknown key IDs in a configured list.
- `cors.allowed_origins`: absolute HTTP(S) origins or `*`.
- `cors.allow_credentials`: cannot be combined with wildcard origin.
- `paths`: configurable canonical paths for health, discovery, OAuth, session auth, WebAuthn, PEP, logout, and related endpoints.
- `device_verification_user_code_rate_limit`: positive `max_attempts_per_ip` and `window_seconds` for submitted RFC 8628 user-code lookups at the verification GET/HEAD endpoint; defaults to 20 per 300-second fixed window. Blank-form visits do not spend the budget. qidd keys the process-local limiter by the TCP peer IP, not `Forwarded` or `X-Forwarded-For`; multiple replicas and restarts have independent budgets. Clients behind shared proxies or NAT share the peer budget, so tune this policy for aggregate traffic and/or enforce a client-address limit at a trusted edge while restricting direct backend access.
- `trust_chain_max_depth`: deployment-wide maximum statements including leaf and anchor for `/federation/v1/trust-chain/validate` (positive `u64`, default 5). Checked before signed token decoding and during structural validation. Validation fails closed if the limit cannot fit `usize`. `/federation/:realm/discover` routes inbound providers and does not process signed chains.
- `max_dcr_request_bytes`: maximum dynamic client registration request body in bytes; default 2097152 (2 MiB, matching axum's previous default); must be positive; requests over the limit are rejected before parsing. On signed routes the same limit also bounds the HTTP message signature layer's first content-digest read+hash, so oversized signed bodies are rejected with HTTP 413 before signature verification and never reach parsing. Values above 16 MiB (16777216) are rejected at load when HTTP message signatures are enabled with `require_content_digest`, because the content-digest verifier buffers request bodies up to that limit; lower the DCR limit or disable digest requirement to use a larger value.
- `dcr_registration_access_token_ttl_seconds`: lifetime in seconds of dynamic client registration access tokens; positive `u64` at most `usize::MAX` (platform representation of the `exp` claim), default 3600 (one hour). Issuance computes `exp` with checked arithmetic and fails closed if `now + ttl` is unrepresentable.
- `quic`: opt-in QUIC listener, disabled by default. When `enabled`, `bind` (default `[::]:4433`) must be a valid socket address, `certificate_path` and `private_key_path` must point at readable certificate/key material, and `max_bidi_streams` must be positive. `qidd` only serves QUIC when built with its `quic` cargo feature; otherwise enabling `server.quic` fails startup. This remains a helper-level transport: it accepts and drains bidirectional streams and makes no mdoc/OID4VP interoperability claim.
- `hsts`: controls the `Strict-Transport-Security` response header. Defaults are `enabled: true`, `max_age_seconds: 31536000` (one year), `include_subdomains: true`, and `preload: false`. The header carries `max-age=<seconds>` plus `includeSubDomains` and `preload` when those flags are set. qid sends it only when `server.public_base_url` uses `https`; an `http` public URL disables it regardless of `enabled`. `preload` is an operator opt-in that still requires submission to browser preload lists.

### Notification delivery

`server.notification` is optional and absent by default: no transport is composed
and email-verification issuance fails closed. Configure one delivery provider:

```yaml
server:
  public_base_url: https://qid.example.com
  notification:
    provider: https://notifications.example.com/deliver
    timeout_seconds: 10
    max_concurrent_deliveries: 16
realms:
  - id: example
    # Other required realm fields omitted.
    authentication:
      password_reset:
        ttl_seconds: 900
        max_issuances_per_window: 5
        issuance_window_seconds: 3600
      email_verification:
        ttl_seconds: 600
        max_attempts: 5
        max_issuances_per_window: 5
        issuance_window_seconds: 3600
      mfa:
        push:
          enabled: true
          ttl_seconds: 300
          max_attempts: 5
          max_issuances_per_window: 5
          issuance_window_seconds: 3600
          resend_cooldown_seconds: 30
          recent_reauth_seconds: 300
          max_destination_bytes: 1024
          max_proof_bytes: 4096
```

`provider` must be an absolute HTTPS adapter URL (no user information, query or
fragment), or an `smtp://` / `smtps://` server URL (no credentials, query, fragment
or path other than `/`). `timeout_seconds` defaults to `10` and must be positive.
The daemon composes the existing worker HTTPS/SMTP implementation; resource APIs
use only the core transport contract, not a separate provider framework. HTTPS
receives the worker notification JSON envelope (`channel`, `provider`,
`recipient`, `subject`, `body`, `template_id`, `data_json`). SMTP uses the existing
worker environment configuration (`QID_SMTP_FROM`, optional paired
`QID_SMTP_USERNAME` / `QID_SMTP_PASSWORD`); credentials must not be placed in the
provider URL. Provider configuration and request/response debug output redact
secret-bearing values. Adapter acceptance is not verification: only a correctly
confirmed, persisted challenge can verify a stored email address.

Password-reset issuance uses the realm's `authentication.password_reset` policy:
`ttl_seconds` defaults to 900, `max_issuances_per_window` to 5,
and `issuance_window_seconds` to 3600; all three must be positive. All three
may be omitted independently. Expiry is server time plus the configured TTL;
public requests accept only `user_id` and optional `device_id`, never risk, time,
TTL or budget selectors. The token binds to the current delivery mailbox.
The budget is enforced atomically per realm/account with token insertion. All
records at or after `server_creation_time - issuance_window_seconds + 1` count,
including consumed, expired and delivery-failure records. At the exact window
boundary the old record stops counting. Suppression creates no token or mail.

For password reset, email verification, email magic links and SMS recovery,
admission rejects timestamps before the latest issuance for that account and
purpose, including on clock rollback. Successful admission retires expired
records outside the configured window. Use consistent settings across writers;
lengthening a window cannot restore retired history. If a full longer lookback
is required immediately, pause issuance for the new window before switching.

`server.notification.max_concurrent_deliveries` defaults to 16 and must be
positive. It sets the capacity of two independent, process-local pools across all
realms: interactive notification work and optional outbound callbacks. This is a
per-pool limit, not a combined process-wide limit. The interactive pool bounds
background password-reset persistence, delivery and audit. A request tries to
reserve a slot before spawning; no slot means suppression, not a queued task or a
budget charge. Slots are released on every completion/error/cancellation path.
This setting does not change the synchronous email-verification flow or worker
job scheduling. Unknown/ineligible/unconfigured, over-budget, capacity-suppressed
and failed delivery cases all retain the same generic `202` password-reset
response. The per-account rolling budget is repository-backed; the task bound is
per process. Traffic/IP controls belong at qpx ingress, not in qid, and forwarded
IP headers are not trusted for these controls. See [the API contract](http-api.md#password-reset).

Shared Signals publishers and OIDC back-channel logout use the separate callback
pool. Each Shared Signals publisher queues up to `max_concurrent_deliveries`
events and holds at most one additional event while waiting for a callback slot;
it starts a task only after acquiring one. Each SET request uses
`server.notification.timeout_seconds`. Shared Signals delivery remains
best-effort: a full queue drops the newest event without blocking the caller, and
shutdown can discard unfinished work.

OIDC logout callback intents are committed atomically with local session
revocation, then dispatched asynchronously with at most
`max_concurrent_deliveries` concurrent callback requests per process. Only a
client with a token family issued in that browser session is a logout recipient;
registered clients that did not participate receive no callback or iframe. A
back-channel token uses the subject actually issued to that client (including
its pairwise subject), and contains no internal browser-session identifier. The
front-channel iframe carries only the issuer because qid does not issue an RP
session identifier in ID tokens. The `protocols.oidc.logout.frontchannel` and
`backchannel` switches independently gate browser iframes and durable callback
intents; disabling front-channel suppresses its iframes without disabling eligible
back-channel delivery. Before each POST, the worker rechecks current realm,
registration, callback URI, destination policy and session participation.
It reuses the same JTI and expiry for up to five attempts with short backoff, and
expires five minutes after issuance. Terminal endpoint rejection or retry
exhaustion is logged and the record is removed. The worker reclaims leases after
restart and uses the callback pool, so local logout never waits for remote
endpoint health or callback capacity.

`protocols.oidc.logout.max_pending_deliveries` is a positive per-realm limit on
queued callback records. It defaults to 4096. When a logout's back-channel batch
would exceed this limit, qid atomically commits local session revocation without
admitting any record from that batch: the existing queue is unchanged, and the
browser endpoint returns an HTTP 503 warning instead of redirecting as though all
RPs were notified (the session cookie is still cleared, and
eligible front-channel iframes are still rendered). Batches that fit are admitted
atomically with revocation. Persistence failures return an error rather than
claiming success; if a commit outcome is ambiguous, any intents that did commit
remain owned by the worker. The queue never grows past the configured capacity,
and expired records are cleaned in bounded batches.

Path values must start with `/`, must not be empty, and must be unique.

OAuth clients using `tls_client_auth` or `self_signed_tls_client_auth` can authenticate directly to `qidd` when `tls.client_ca` is configured. The TLS layer validates the certificate path before the OAuth layer binds the SHA-256 leaf thumbprint. Authenticated PEP-provided mTLS metadata remains available for deployments that terminate client TLS at a registered enforcement point.

Selected default paths:

| Setting | Default |
| --- | --- |
| `health` | `/health` |
| `ready` | `/ready` |
| `jwks` | `/jwks` |
| `authorize` | `/oauth2/authorize` |
| `par` | `/oauth2/par` |
| `token` | `/oauth2/token` |
| `introspect` | `/oauth2/introspect` |
| `revoke` | `/oauth2/revoke` |
| `userinfo` | `/oidc/userinfo` |
| `assertion` | `/pep/:realm/assertion` |
| `pep_decision` | `/pep/decision/v1/evaluate` |
| `authzen_evaluation` | `/access/v1/evaluation` |
| `authzen_evaluations` | `/access/v1/evaluations` |
| `authzen_evaluations_max` | `100` |
| `authzen_search_subject` | `/access/v1/search/subject` |
| `authzen_search_resource` | `/access/v1/search/resource` |
| `authzen_search_action` | `/access/v1/search/action` |
| `authzen_search_max` | `100` |
| `authzen_search_scan_max` | `1000` |
| `well_known_authzen_configuration` | `/.well-known/authzen-configuration` |

The CAPPORT bind, unbind, and lookup control routes are mounted only when
at least one realm sets `network_aaa.capport: true` (default `false`); each
handler re-checks the requested realm. qidd does not expose the RFC 8908 status
API, which belongs at the enforcement point that observes network admission.

## Storage

`storage.primary` supports:

- `type`: defaults to `sqlite`.
- `url`: direct URL or file path.
- `url_env`: environment variable containing the URL.

`QID_` is reserved for configuration overrides (see [Loading Order](#loading-order)),
so `url_env` names in config files must not use that prefix: setting such a variable is
read as a configuration override instead of a storage URL. The samples use
`DATABASE_URL` and `STORAGE_CACHE_URL`.

The file-backed JSON store uses one versioned format; the daemon refuses any
other version instead of converting it. For a one-time offline upgrade from an
unversioned store, see [file-store upgrade](operations.md#one-time-file-store-upgrade).

`storage.file.flush_mode` controls the file-backed JSON backend:

- `immediate`: default; every mutation is flushed durably before returning.
- `interval_ms(N)`: mutations mark the store dirty and a background task flushes at the interval; `qidd` also flushes during graceful shutdown.
  Session revocation and OIDC logout delivery changes always commit before returning, even in interval mode.

An explicit `url` takes precedence over `url_env`, which is ignored when `url`
is configured. A configured `url` must not be blank, even when `url_env` is also set. A configured `url_env` is required: the
daemon and every tool fail at startup or when a command opens storage if the
named variable is unset, non-Unicode, or blank after trimming. The error names
the variable but never prints its value. The caller default applies only when
neither `url` nor `url_env` is configured; it is never a fallback for an
unusable configured source.

Backend selection:

- `sqlite:*` and `postgres:*` use SQL.
- Other values use file-backed JSON.

Redis/Valkey-style cache settings require endpoints, a non-empty key prefix, and a positive TTL when enabled. When `storage.cache.endpoints` is omitted, `storage.cache.url_env` supplies a single endpoint; an unset, non-Unicode, or blank variable fails the cache check instead of producing an empty endpoint list. Explicit endpoints take precedence over `url_env`, are trimmed, and must not be blank.

## Crypto

`crypto.default_alg` must be `ES256`, `RS256`, or `EdDSA`. Local signer generation in `qidd` currently supports `ES256` and `EdDSA`.

Set `QID_KEY_PASSPHRASE` or `crypto.key_passphrase_file` to store local signing keys as `.pem.enc` files. When a passphrase is configured and a plaintext local PEM already exists, `qidd` encrypts it on startup and moves the plaintext file to `.bak`.

`crypto.keyrings[]` fields:

- `name`: unique keyring name.
- `realm_id`: optional realm scoping.
- `purposes`: `oidc_token`, `saml_assertion`, `pep_assertion`, `audit_log`, `browser_session`, or `other:<name>`.
- `signer.type`: `local`, `kms`, `hsm`, or `pkcs11`.
- `signer.uri`: required for remote signer types.
- `signer.public_jwk`: required for remote signer types.
- `signer.timeout_ms`: positive remote-call timeout in milliseconds; defaults to 30000 and is not valid for local signers.
- `rotation.max_age_days` and `rotation.overlap_days`.

Remote signer JWKs must include `kty`, `kid`, and `alg`; `kid` must match the
keyring name, `use` must be `sig` when present, and private JWK members are
rejected. RSA keys must be at least 2048 bits. Runtime support currently includes
AWS KMS ES256 for `qidd` and `qid-worker` when each is built with
`aws-kms-signer`; official qidd release binaries enable it. The URI must use
`aws-kms://`, and the configured public JWK must match the KMS key. Other KMS
providers, HSMs, and PKCS#11 remain unsupported at runtime. See
[key material operations](operations.md#key-material) for AWS region and credentials.

The worker uses `audit_log` keyrings exclusively for audit signing; these rings
must list no other purposes and do not enter qidd's token JWKS. See
[signed audit archives](operations.md#signed-audit-archives) for realm scoping
and offline verification.

## Realms

Each realm requires:

- `id`: URL-safe, callback-stable path segment using `[A-Za-z0-9._~-]`; dot segments (`.` and `..`) are rejected because URL parsers normalize them away.
- `issuer`: valid URL.

Optional realm fields include:

- `display_name`
- `tenant_id`
- `clients`
- `protocols`
- `authentication`
- `sessions`
- `pep_registrations`
- `policy`
- `pairwise_subject_secret`: provider-held secret that keys pairwise subject identifiers for clients with `subject_type: pairwise`, SAML `pairwise-id` attributes released by the realm's SP attribute policy and SAML persistent NameIDs. It is absent by default; when present it must be at least 32 bytes. A pairwise client in a realm without the secret fails closed at token issuance; SAML responses releasing `pairwise-id` or requesting persistent NameID fail closed without a usable secret, and persistent NameID is omitted from metadata. Public-subject clients and SAML responses using only email NameID need no configuration. Persistent NameID is a 22-character pairwise value bound to the realm issuer, user and requesting SP; SP-initiated SLO resolves the signed SessionIndexes first and verifies that value against their subject, so the raw user id cannot be used. SSO also records an SP-bound reverse binding for each persistent NameID so a signed AttributeQuery from that SP can resolve the issued value; its subject is the bound session user, never the NameID text. Changing this secret changes every pairwise subject, SAML pairwise-id and persistent NameID already issued in that realm and invalidates the earlier persistent AttributeQuery bindings.
- `pairwise_sector_memberships`: per-realm map from the exact immutable client
  record ID (`Client.id`) to a canonical host. It defaults to an empty map.
  Record IDs are case-sensitive, must be nonempty and contain no whitespace or
  control characters. The public OAuth `client_id` is caller-chosen and
  reusable across DCR records, so it must never be used as a key: a name match
  does not enroll any record. Write host values exactly as the URL host parser
  serializes them (for example, `shared.example.com`), with no scheme, port,
  path, or normalization. To let two records in the same realm receive the same
  pairwise subject for a user, explicitly list each record ID with the same
  host:

  ```yaml
  pairwise_sector_memberships:
    cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA: shared.example.com
    cl_01JBBBBBBBBBBBBBBBBBBBBBBBBB: shared.example.com
  ```

  Pairwise DCR enrollment is two-step because a fresh record ID is random and
  cannot be preconfigured: first register as an ordinary public client (omit
  `subject_type: pairwise`), have the operator review the exact record `id`
  via the admin `GET /admin/api/v1/:realm/clients` listing and add that `id`
  to this map with the intended host. After qidd loads the updated config,
  have the client use its registration access token to `PUT` pairwise metadata (`subject_type:
  pairwise` plus a matching `sector_identifier_uri` or `redirect_uris` host).
  A DCR `POST` requesting pairwise is rejected; a mapping for its public
  `client_id` never authorizes the new record. Deleting a registration and
  re-registering the same public `client_id` creates a different record `id`
  and inherits no membership. Pairwise management `PUT` requires the enrolled
  record's metadata host to match its binding. Authorization-code and CIBA
  token issuance also fail closed if the binding is missing or disagrees with
  persisted metadata; they use only the configured host to derive the pairwise
  subject. Changing the host changes the subject once the metadata matches
  again. Public subjects and SAML identifiers do not use this map. See the
  [registration rules](http-api.md#pairwise-client-registration) for how the
  metadata host is selected and why the sector URI is not proof of membership.

### Persistent NameID cutover

Enabling persistent NameID changes the identifier an SP receives at SSO: an SP
keyed by a previously issued raw user ID sees a new principal. An old raw ID is
rejected under the persistent format, and an old persistent NameID cannot be used
for SP-initiated logout because qid derives the expected value from the session's
subject and the requesting SP. Persistent AttributeQuery resolves only the value
SSO issued for that SP while its secret and issuing session remain valid; a value
from another SP, another secret or an ended session is denied. This section is the
canonical cutover sequence; the [SAML HTTP notes](http-api.md#saml) link here.
Cut over in a maintenance window, in this order:

1. Add and pin a `pairwise_subject_secret`, and switch the SP to the persistent
   format. Keep the old format configured for SPs that have not cut over rather
   than accepting raw IDs under the persistent format.
2. Start a fresh SSO session and obtain an assertion with the new persistent
   NameID; qid issues it only when that SP requests the persistent format. Relink
   each SP account from the old ID to that value.
3. Drain or terminate sessions started under the old NameID, leaving the fresh
   SSO session from step 2 live.
4. While that session is live, verify a new SSO enrollment and the SP's configured
   persistent-format AttributeQuery with the fresh value. AttributeQuery requires
   the issuing session to remain live, so checking it after logout reports a
   denial even on a healthy deployment.
5. Finally verify SP-initiated SLO with a bound SessionIndex and the new NameID.
   For any later AttributeQuery check, create another fresh SSO session first.

Remove the old identifier only after all five steps pass.

When multiple realms are configured, each issuer must match:

```text
<server.public_base_url>/realms/<realm.id>
```

## Static Clients

`realms[].clients[]` supports:

- `client_id`
- `id`
- `client_type`: `public` or `confidential`
- `token_endpoint_auth_method`
- `client_secret` or `client_secret_hash`
- `mtls_certificate_thumbprints`
- `jwks`
- `redirect_uris`
- `grant_types`

Validation rules:

- `grant_types` must not be empty.
- `implicit` and `password` grants are forbidden.
- Entries outside the eight implemented grants are rejected; static config, DCR, token redemption, and admin client creation share that set.
- Public clients must use `token_endpoint_auth_method=none` and cannot declare secrets.
- Public clients cannot use `client_credentials`.
- Confidential clients using `client_secret_basic` or `client_secret_post` need a secret or hash.
- `private_key_jwt` clients need `jwks.keys`.
- mTLS clients need certificate thumbprints.
- Authorization code clients need redirect URIs.
- Redirect URIs cannot contain wildcards or fragments.
- Redirect URIs must use HTTPS, except loopback HTTP (localhost, 127.0.0.0/8, ::1).

## Protocols

`realms[].protocols` contains:

| Section | Purpose |
| --- | --- |
| `oidc` | OIDC enablement, auth code, PKCE, request object policy, discovery, userinfo, logout, session management. |
| `oauth` | Introspection, revocation, PAR, RAR, DPoP, mTLS, device flow, CIBA, DCR, private_key_jwt, JARM, token TTL, resource servers, and optional identity chaining. |
| `saml` | SAML IdP routes, metadata signing, assertion signing/encryption, SP registration, clock skew. SP signing certificates accept PEM or bare standard base64 DER; encryption certificates require a compact bare standard base64 DER value. |
| `scim` | SCIM base path, cursor secret, callback host allowlist, [Bulk limits](#scim-bulk-limits), and optional [custom User schemas](#scim-custom-user-schemas). |
| `fedcm` | FedCM route surface. The `enabled` switch decides whether a realm serves the FedCM routes and appears in the FedCM discovery documents; it is off unless the configuration sets it. |
| `federation` | Inbound OIDC/SAML/social/Kerberos providers, claim mappings, per-provider `trusted_audiences`, optional per-provider `authorization_response_iss_parameter_supported` (default `false`), `transaction_ttl_seconds` (default 300, must be positive), and `provider_response_max_bytes` (default 1 MiB, any positive value). |
| `directory` | LDAP, Active Directory, CSV HR pulls, and inbound HR webhook bindings; sync filters and attribute mapping apply only to pulls. |
| `ciam` | Consent, progressive profile, identity proofing, privacy dashboard. |
| `vc` | Dedicated issuer key reference and credential lifetime ceiling; the deployment serves qid-private VC routes plus OID4VCI `jwt_vc_json` for supported asymmetric issuer signers; `dc+sd-jwt` additionally requires a valid HTTPS `server.public_base_url`. |
| `workload` | SPIFFE, SVID, RATS/EAT, token exchange, CA key reference. |
| `network_aaa` | RADIUS/TLS/EAP/CAPPORT/CoA/accounting/directory authority. |
| `aauth` | Opt-in Person Server discovery (`person_server_issuer`) plus the subject secret file (`subject_secret_file`) that enables person-token issuance. Disabled unless set. |

### OAuth identity chaining

`protocols.oauth.identity_chaining` is disabled by default. A source realm lists
exact destination authorization-server issuers, the allowed scope ceiling, and
the local clients allowed to request grants:

```yaml
protocols:
  oauth:
    identity_chaining:
      enabled: true
      grant_ttl_seconds: 60
      destinations:
        - issuer: "https://as-b.example"
          scopes: [read]
          requester_client_ids: ["service-a"]
```

A source realm must also configure `pairwise_subject_secret`; the issued grant
contains a destination-specific pseudonymous `sub`, never the source user ID,
and the `urn:qid:identity-chaining` claim set to `v1` so the destination can
distinguish it from ordinary access tokens. The request must set
`requested_token_type` to
`urn:ietf:params:oauth:token-type:jwt`, provide exactly one configured
`audience`, and explicitly request `scope`. The requested scope must be present
in both the qid access token and the destination's configured `scopes` list.
`resource` and `authorization_details` are not accepted by this profile.

The destination realm opts in separately and pins the source issuer's public
signing keys plus the local redeemers it trusts:

```yaml
protocols:
  oauth:
    identity_chaining:
      enabled: true
      grant_ttl_seconds: 60
      trusted_issuers:
        - issuer: "https://as-a.example"
          jwks:
            keys:
              - kty: EC
                crv: P-256
                kid: "replace-with-source-signing-kid"
                use: sig
                alg: ES256
                x: "replace-with-source-public-x"
                y: "replace-with-source-public-y"
          requester_client_ids: ["service-b"]
```

Replace the JWK placeholders with the source realm's real public signing key;
private JWK members are rejected, and qid does not fetch trust keys from a URL.
`grant_ttl_seconds` defaults to 60: the source uses it as its grant lifetime,
and the destination rejects grants whose `exp - iat` exceeds its configured
maximum. Keep the two settings compatible. The destination accepts one exact
`aud` equal to its realm issuer or token endpoint; it does not accept multiple
audiences. For source-key rotation, deploy the new public JWK to every
`trusted_issuers[].jwks.keys` set before the source begins signing with it;
keep the old key until grants signed by it have expired (the configured maximum
lifetime plus up to 60 seconds for accepted future `iat` skew), then remove it.
qid does not refresh issuer keys dynamically. The destination client must also
independently authenticate and allow `urn:ietf:params:oauth:grant-type:jwt-bearer`;
its requested access-token audience and scopes still pass the destination's
normal resource-server policy. See [cross-domain identity chaining](http-api.md#cross-domain-identity-chaining)
and the [RFC 10092 boundary](standards.md#rfc-10092-oauth-identity-and-authorization-chaining-across-domains).

`protocols.aauth` carries `person_server_issuer` and an optional
`subject_secret_file`. `person_server_issuer` is a dedicated Person Server
identifier (`https` scheme, lowercase ASCII host, and no port, path, query,
fragment, or userinfo; no trailing slash) that identifies one realm's Person
Server. It defaults to absent (Person Server surface off). One realm per
Person Server issuer: configuring the same identifier on two realms fails
configuration loading. The Person Server is served on its own host only (see
[AAuth Person Server](http-api.md#aauth-person-server)); the main public host
never serves its metadata.

`subject_secret_file` is optional and defaults to absent. It names a private,
deployment-managed file holding the raw bytes used to key person-token
`sub` derivation (this file path string is not itself a secret). Person-token
issuance is enabled exactly when this file is configured and the signer holds
a key: the active-grant path then issues tokens and discovery advertises
`person_token_endpoint`; without either, issuance fails closed with
`501 unsupported` and the endpoint stays unadvertised. Discovery works without
it. When set, the file
must hold between 32 and 4096 bytes, every replica must use the same bytes,
and the file itself is never logged or committed. Validation rejects a blank
path and a path without `person_server_issuer`, but never reads the file:
secrets load once at state construction and fail startup closed when unreadable
or out of bounds. Rotating the file contents changes every derived subject
and requires operator action; rotating JWT signing keys does not.

Only the direct profile is supported: one Person Server per realm, served on
its dedicated HTTPS host, with no federation/broker, missions, upstream
tokens, or subagent delegation (the `mission_s256`, `upstream_token`, and
`subagent_token` request fields are rejected). Agents authenticate only
through a prior enrollment for the user; unknown keys are rejected before any
consent state is touched. Person tokens identify the person to the named
resource only: they carry no scope, account, or other authority, and the
Person Server performs no resource-side enforcement — the resource server
validates the token against the advertised JWKS and enforces access.
Revoking consent or the enrollment stops future issuance; already-issued
tokens stay valid until their `exp` (at most one hour). Expired interactions
and grants are reclaimed by `qid-worker push-cleanup` (see [Push and protocol
state cleanup](operations.md#push-and-protocol-state-cleanup)).

`protocols.ciam` carries `consent`, `identity_proofing`, and `attestation` with
`trusted_admin_ids`, `release_client_ids`, `allowed_frameworks`, and
`allowed_claims`. Release requires proofing and consent together with OIDC and its
authorization code flow, nonempty framework and claim allow-lists, and an explicit
`release_client_ids` entry for the requesting client.

### Dynamic client registration

`realms[].protocols.oauth.dynamic_client_registration` accepts `enabled` (default
`false`), `allow_open_registration` (default `false`), and two optional positive
limits:

- `initial_access_token_max_registrations`: maximum successful registrations per
  initial access token (IAT). Absent means unlimited reuse until the token expires.
- `open_registration_max_clients`: admission threshold for tokenless (open)
  registration. While the realm's live client count (however created) is at or
  above this value, tokenless registrations are refused; protected IAT
  registrations are not gated and may take the total above it. Absent (the
  default) means unlimited.

Under `protocols.oauth`:

```yaml
dynamic_client_registration:
  enabled: true
  allow_open_registration: true
  open_registration_max_clients: 100
```

See [Dynamic client registration](http-api.md#dynamic-client-registration) for
the wire behavior: the open cap counts live client records per realm and refuses
further tokenless registrations with HTTP 409 once reached, without affecting
protected IAT registrations.

### SCIM Bulk limits

Set positive integers in `realms[].protocols.scim` to override these defaults:

| Setting | Default | Advertised as |
| --- | --- | --- |
| `max_bulk_operations` | 100 | `bulk.maxOperations` |
| `max_bulk_payload_size_bytes` | 1,048,576 (1 MiB) | `bulk.maxPayloadSize` |

`ServiceProviderConfig` reports the authenticated realm's limits. See the
[Bulk API](http-api.md#bulk-limits) for how requests are measured and rejected.

### SCIM custom User schemas

`realms[].protocols.scim.custom_schemas` is empty by default. Each entry needs a
unique schema URN, a name, a description, and one or more attributes. Do not reuse
built-in schema IDs. Attribute names start with a letter and use ASCII letters,
digits, `_`, or `-`. Schema IDs must be unique under ASCII case-insensitive
comparison of the full URN, matching the schema-prefix comparison of qualified
attribute paths in [RFC 7644 §3.10](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.10):
IDs that differ only in ASCII case are duplicates. Attribute names match
case-insensitively. Discovery and responses use the configured spelling.

The optional `storage_key` identifies persisted values and filter data, not the
schema on the wire. It defaults to the ASCII-lowercased schema URN, so existing
rows and filters keep working. Effective keys are case-sensitive and must be
unique within the realm. They must be non-empty and use printable ASCII without
spaces, double quotes, or backslashes.

Changing a schema's configured ID spelling changes its default key; set the
existing effective key explicitly with `storage_key` to keep stored values
visible. Adding or removing schemas does not change another schema's key.
Changing an effective key or reassigning it while stored data still uses it
requires a reviewed data migration; qid does not move the values or filter data
automatically.

```yaml
# In a realm's protocols.scim block:
custom_schemas:
  - id: urn:example:scim:schemas:Profile
    name: Profile
    description: Organization-specific User profile
    attributes:
      - name: staffCode
        type: string
        required: true
        case_exact: true
      - name: costCenters
        type: integer
        multi_valued: true
```

`type` defaults to `string`; other supported types are `boolean`, `integer`,
`decimal`, `dateTime` (RFC 3339), `binary` (base64 or base64url), and `reference`
(absolute or relative URI; not dereferenced). `complex` requires subattributes,
which this configuration does not support. `multi_valued`, `required`, and
`case_exact` default to `false`; only strings can set `case_exact`. Each extension
is optional, but its required attributes must be assigned when the extension is
supplied. Mutability is `readWrite` by default; `readOnly`, `immutable`, and
`writeOnly` are also supported. Since SCIM clients cannot set `readOnly` attributes,
they cannot be configured as required. `returned` is `default` unless otherwise
set to `always`, `never`, or `request`. `writeOnly` attributes must use `never`,
which is their default. See the [SCIM API](http-api.md#scim) for wire behavior.

### OIDC authorization-code PKCE

`realms[].protocols.oidc.authorization_code.pkce_required` defaults to `true`
and requires S256 PKCE for all authorization-code clients. Public clients always
require S256 PKCE, even when this setting is `false`; disabling it only permits
confidential clients to omit PKCE. When a challenge is supplied, qid accepts
only a canonical 43-character base64url S256 challenge. At redemption, public
codes without a challenge are refused, and `code_verifier` is rejected for any
code that was not bound to a challenge.

### OAuth token lifetimes

`realms[].protocols.oauth.tokens` sets one lifetime, in seconds, per issued
artifact. Every field is optional and defaults independently when omitted:

| Setting | Default | Artifact |
| --- | ---: | --- |
| `access_token_ttl_seconds` | 3600 | Access tokens |
| `refresh_token_ttl_seconds` | 86400 | Refresh tokens |
| `id_token_ttl_seconds` | 3600 | ID tokens |
| `auth_code_ttl_seconds` | 300 | Authorization codes |
| `par_request_ttl_seconds` | 300 | Pushed authorization requests |
| `device_code_ttl_seconds` | 1800 | Device authorization codes |
| `backchannel_authentication_ttl_seconds` | 600 | CIBA backchannel authentication requests |

All seven must be positive, and each must stay representable as an `i64` epoch
expiry; zero or an unrepresentable value is a load-time configuration error
naming `protocols.oauth.tokens`. The refresh lifetime is persisted with each
token family at issuance as its initial expiration: rotation never extends a
family past it, and raising the configured value later does not extend grants
already issued. `access_token_format` defaults to `jwt`; `opaque` selects
opaque reference access tokens instead.

### OAuth 2.1 code redemption

`realms[].protocols.oauth.oauth2_1_code_redemption_client_ids` defaults to an
empty list. Add exact client IDs here only for clients configured to use the
OAuth 2.1 draft authorization-code redemption shape, which omits
`redirect_uri` at the token endpoint. A supplied value must still exactly
match the authorization code's registered URI. Omission is accepted only for
these selected clients and only for codes bound to an S256 PKCE challenge; all
other clients continue to require `redirect_uri`, even when they use PKCE.
This is an operator-selected client policy, not a request parameter or a claim
of OAuth 2.1 conformance; the version remains a draft.

### OAuth Client ID Metadata Document policy

`realms[].protocols.oauth.cimd_clients` defaults to `[]`, and
`realms[].protocols.oauth.cimd_boundary` defaults to absent (disabled).
Each `cimd_clients` entry opts one exact URL into the
[public OAuth code flow](http-api.md#oauth) of CIMD draft 03; `cimd_boundary`
opts a whole DNS suffix realm into the same flow without per-client records.
The realm must enable OIDC and authorization code and allow direct requests
(no mandatory PAR or signed request object). Only such configured realms
advertise `client_id_metadata_document_supported: true`, including
boundary-only realms. No metadata is fetched on startup, cached, or saved as
a registration. A stored client of the same ID in any configured realm blocks
discovery, including boundary-admitted IDs.
All six fields are required per `cimd_clients` entry:

- `client_id`: exact HTTPS document URL with a domain and a non-root path.
  Use the serialized spelling (lowercase host, omit default port); no credentials,
  dot segments or fragment. The query, if present, is part of the ID. Each ID
  must be unique across all realms and distinct from every static client ID.
- `address`: pinned public unicast IPv4 or IPv6 address, not a hostname or
  special-purpose address. The URL supplies the TLS name and port. Operators
  manage pin rotation and network egress controls.
- `timeout_seconds` and `max_bytes`: positive integers limiting total retrieval
  time and response body bytes, respectively.
- `resource`: one exact indicator from a single server's `resources` list in
  the same realm's `protocols.oauth.resource_servers`, not an audience fallback.
- `allowed_scopes`: nonempty list of distinct OAuth scope tokens excluding
  `openid` and `offline_access`. If the server lists scopes, each token must
  appear there. The policy requires the explicit resource and a nonempty
  subset of these scopes; it supplies no implicit scopes.

`cimd_boundary`, when present, requires all five fields:

- `allowed_host_suffixes`: nonempty list of distinct registrable-looking
  domains (lowercase ASCII `[a-z0-9-]` labels separated by dots, at least two
  labels, no leading/trailing hyphen or dot, each label at most 63 bytes,
  total at most 253 bytes, never an IP literal). An identifier is admitted iff
  its host equals a suffix or is a subdomain of one (`host == suffix` or
  `host` ends with `.{suffix}`). Lookalikes without a dot boundary
  (`evil-example.com`, `example.com.evil.com`) and IP-literal hosts never
  match.
- `timeout_seconds` and `max_bytes`: same positive limits as exact entries.
- `resource` and `allowed_scopes`: same target and scope-ceiling rules as
  exact entries, resolved against the same realm's `resource_servers`.

Exact entries keep their semantics and win over the boundary on an exact ID
match. Boundary retrieval resolves the URL host (explicit port or 443) at
fetch time, requires every resolved address to be public unicast, pins the
connection to the first resolved address, and fetches exactly as pinned
sources do (TLS name from the URL host, same timeout, size and redirect
rules). Resolution failure or a non-public address fails closed without
registration fallback or unpinned fetch. Operators still control egress and
DNS trust for the admitted suffixes. Absent `cimd_boundary` keeps the default
denial; no implicit scopes are supplied.

### AuthZEN resource search types

`realms[].protocols.oauth.authzen_resource_types` declares, per AuthZEN
resource type, the resource identifiers belonging to that type for
Authorization API 1.0 §8 resource search. It defaults to an empty map: with
no entry for the requested type, resource search returns empty — except the canonical `resource_server`
type, which with no entry enumerates the realm's configured
`resource_servers` (audiences plus resource indicators) as it did before
this mapping existed, so existing deployments keep that search without
migrating configuration; an explicit `resource_server` entry overrides the
fallback. Each key is
a resource type (blank keys are rejected); each value lists the identifiers
enumerated for that type when the policy permits them (blank identifiers are
rejected, an empty list declares an empty set, and duplicates are
deduplicated at read time). Identifiers need not repeat
`protocols.oauth.resource_servers` entries: that list governs OAuth audience
and indicator issuance, while this mapping governs which identifiers a
resource-search type enumerates.

```yaml
realms:
  - id: corp
    protocols:
      oauth:
        authzen_resource_types:
          document: [reports.example, archive.example]
          invoice: [billing.example]
```

### OAuth introspection signing

`realms[].protocols.oauth.introspection.jwt_response` enables the existing
proprietary `response_format=jwt` representation and the standard signed response
selected by `Accept: application/token-introspection+jwt`. The standard response
uses the realm's `signed_response_alg` (`RS256`, `ES256`, or `EdDSA`; default
`RS256`) and requires it to match the active signer. A mismatch fails closed
without a JSON fallback, and discovery advertises no signing algorithm until the
configuration and signer match. DCR does not accept a per-client
`introspection_signed_response_alg` override; the realm policy controls signing.
Encryption is not configured or advertised.

An inbound OIDC/social provider's `trusted_audiences` lists extra ID-token
`aud` values trusted for that provider besides its `client_id`. The
`client_id` used as the expected audience at the OIDC/social callbacks is
always trusted; omitting `trusted_audiences` (or leaving it empty) trusts
only the `client_id`. After signature/issuer/expiry validation every `aud`
member must equal the expected audience or a `trusted_audiences` entry, so a
token that pairs the `client_id` with an unlisted audience is rejected.
Entries must be nonempty and unique, and malformed `aud` values fail closed.
Setting this option on SAML, LDAP/AD, or Kerberos providers is a configuration
error because those providers do not verify OIDC ID tokens.

An inbound OIDC/social provider can set
`authorization_response_iss_parameter_supported: true` when the upstream is
known to advertise RFC 9207. Then qid requires `iss` on every front-channel
authorization response and validates it against that provider's `issuer`;
a missing `iss` is rejected before token exchange. The flag is optional and
defaults to `false`, which leaves the callback-target binding rule unchanged:
`iss` must match when supplied, and may be absent when the target already
selects one provider.

Enabled front-channel inbound providers (`oidc`, `entra_id`/`entra`/`azure_ad`,
`google_workspace`/`google`, `okta`, `social`) must set `issuer` to an HTTPS URL
with a host and without credentials, query, or fragment, so it is a usable RFC
8414 issuer identifier for RFC 9207 binding. The value is compared byte-for-byte
with the upstream `iss`, so its raw spelling must be exact: ASCII only, with
well-formed `%XX` escapes, no whitespace or control characters, and no path
segment that decodes to `.` or `..`, including percent-encoded spellings. A URL
that only becomes valid after parser repair is rejected. Disabled providers and
other kinds are exempt. Enabled providers sharing one `issuer` must also
configure the same `token_url`, `userinfo_url`, and `jwks_uri` values; multiple
client registrations at one authorization server remain valid. Inline `jwks` is
local verification configuration, so its key-array order does not distinguish
servers.

Enabled `social` providers use `social_provider` as a routing alias, compared
case-insensitively in hint routing and callback paths. Providers may share an
alias: an alias hint that matches more than one enabled provider is rejected,
while an exact canonical `idp_hint` still selects one provider. Shared callback
paths require a matching issuer, and aliasing does not change federated subject
matching. Canonical provider ids and social aliases are exact and callback-safe:
no empty or whitespace-padded values, and no values that percent-decode to `.`
or `..`; other dotted values such as `partner.v2` remain valid.

`realms[].protocols.federation.transaction_ttl_seconds` bounds the signed
browser-bound proof issued by `GET /federation/:realm/transaction/start` for
inbound OIDC/social callbacks. One positive value sets the JWT lifetime, the
`__Host-qid-federation-tx` cookie `Max-Age`, and the single-use cache TTL;
omitting it defaults to 300 seconds, and zero is rejected at realm validation.

Inbound OIDC/social ID tokens verify against the provider JWKS with `kid`
match plus `iss`/`aud`/`exp` and explicit audience-trust checks; `HS256/HS384/HS512`
and any other non-allowlisted `alg` are rejected fail-closed (`client_secret`
stays a code-exchange credential only). Inline `provider.jwks`, when present,
is used without any fetch and preserves the existing verification behavior. A
remote fetch happens only when a token response carries an ID token and inline
`jwks` is absent; otherwise the callback uses userinfo without fetching.

Remote fetching is configured per realm under
`realms[].protocols.federation.jwks_fetch`:

| Field | Default | Valid range | Meaning |
| --- | --- | --- | --- |
| `timeout_seconds` | `30` | positive `u64` seconds | HTTP fetch timeout per attempt. |
| `max_response_bytes` | `1048576` (1 MiB) | positive `u64` bytes | Bound applied while streaming the response body. |
| `cache_ttl_seconds` | `300` | any `u64` seconds | TTL for the fetched set in the shared cache; `0` disables caching. Cache writes are best-effort: an unrepresentable TTL (expiry beyond the monotonic clock range) or a write failure leaves the fetched set uncached, so verification keeps working from the just-fetched keys and later requests refetch instead of failing. |
| `refresh_cooldown_seconds` | `30` | positive `u64` seconds | Minimum interval between forced refreshes when a cached set misses the token `kid`. Reserving the cooldown entry is fail-closed: if the reservation fails (for example its expiry is unrepresentable), the kid-miss forced refresh is aborted with a refresh error and that verification fails, while the cached set remains available to later requests for already-known keys. Rotation is not blocked for long: once the cached set expires it is refetched without any cooldown reservation. |

Omitting `jwks_fetch` keeps all four defaults; unknown keys are rejected, and
out-of-range values fail realm validation. The provider response limit
is configured under `realms[].protocols.federation`:

| Field | Default | Valid range | Meaning |
| --- | --- | --- | --- |
| `provider_response_max_bytes` | `1048576` (1 MiB) | positive `u64` | Bound for token and UserInfo response bodies; operator policy enforced exactly as configured while streaming. |

An over-limit `Content-Length` is rejected before reading; chunked bodies are
bounded while streaming. Oversize token bodies fail as `token_exchange_failed`
and oversize UserInfo bodies fail as `claim_extraction_failed`, both before any
link/user/audit writes. The 30-second provider client does not follow redirects.
Both OIDC (`/federation/:realm/oidc/callback`) and social
(`/federation/:realm/social/:provider/callback` and
`/federation/:realm/social/id/:provider/callback`) callbacks share the same
async resolution/verification helper: verification failures return
`id_token_verification_failed` before any link/user/audit writes and never
fall back to userinfo.

A configured `provider.jwks_uri` must be an absolute HTTP(S) URL with a host,
without credentials or a fragment; query strings are allowed. Plain HTTP is
accepted only for loopback (`localhost`, `127.0.0.0/8`, `::1`) so loopback
fixtures can run without TLS; anything else must be HTTPS. The fetch disables
redirects, requires a successful status, parses the body as strict JSON
(duplicate members rejected), and requires a top-level `keys` array; oversize
or malformed documents fail closed. Fetched sets are cached in
`SharedState.shared_cache` keyed by `federation-jwks:<realm>:<provider>`, with
each cached value bound to a SHA-256 digest of the configured `jwks_uri` so a
URL change cannot reuse stale keys. The namespace keeps one key per
realm/provider rather than growing per callback; entries expire at their
configured TTL, including entries left by removed providers. If a cached set
has no key matching the token `kid`, the existing verifier's key-miss result
allows one atomic refresh per realm/provider/URI during the configured cooldown;
a successful refresh replaces the cached set and verification retries once.
This makes provider key rotation recover on the next login while bounding
attacker-driven refreshes. With caching disabled, each callback fetches the
current set directly and the miss-refresh cooldown is not used.

### Inbound Kerberos/SPNEGO providers

A realm with federation enabled can configure an inbound provider with `kind:
kerberos_spnego` (or the `kerberos` alias). It requires an `issuer` and a
`kerberos_spnego` block with `realm`, `service_principal`, and `keytab_path`.
`keytab_path` is a filesystem path to a keytab that QID reads; inline key
material is not accepted. Configuration loading rejects a provider missing
this block or any required field.

Each provider can set these limits in `kerberos_spnego`:

| Field | Default | Values | Purpose |
| --- | --- | --- | --- |
| `keytab_max_bytes` | `1048576` (1 MiB) | positive `u64` | Bounds keytab file reads and parsing. The reader probes one extra byte to detect oversized files. |
| `negotiate_token_max_bytes` | `1048576` (1 MiB) | positive `u64` | Bounds the decoded SPNEGO token and determines the encoded size check before base64 decoding. |

Clients authenticate by sending `POST /federation/:realm/spnego/negotiate`
with `Authorization: Negotiate <base64>` (standard base64, padded or
unpadded). An optional `idp` query parameter selects the provider by id;
without it the realm must have exactly one enabled Kerberos provider. Failures
carry generic errors and a `WWW-Authenticate: Negotiate` challenge.

Validation is cryptographic: the acceptor checks the ticket and authenticator,
time, replay through the shared cache, and the configured service principal
and client realm. The verified `principal` and `realm` flow into claim
mappings and the account-link/JIT path. Multi-leg SPNEGO is not supported; an
incomplete exchange fails closed. Live-KDC interoperability is covered by the
ignored MIT fixture at [../scripts/kerberos/test-mit-spnego.py](../scripts/kerberos/test-mit-spnego.py)
and the [../.github/workflows/kerberos-mit.yml](../.github/workflows/kerberos-mit.yml)
workflow; the fixture is runnable locally with `/usr/bin/python3 scripts/kerberos/test-mit-spnego.py`
against its own disposable loopback KDC. On Linux, install krb5-kdc, krb5-admin-server,
krb5-user, libkrb5-dev and python3-gssapi (the workflow's install step can be reused).
The happy path sends a real KDC-issued ticket through `POST /federation/:realm/spnego/negotiate`,
checking local-subject JIT creation, the CIAM identity link and audit events, and the mutual
AP-REP in the success `WWW-Authenticate` header; replay, tamper, wrong-service and
expired-ticket cases exercise the production acceptor directly. Redis replay retention
is a separate qualification job in that workflow.

An LDAP or Active Directory provider's `connection` holds:

| Field | Purpose |
| --- | --- |
| `url` | The LDAP/AD directory endpoint (`ldaps://` or `ldap://`), or a local CSV file path for `type: csv`. |
| `bind_dn` | The bind DN, used for the directory's simple bind. |
| `bind_password` | The bind password for that DN. |
| `base_dn` | The subtree the sync reads. |
| `connect_timeout_seconds` | The timeout in seconds for the bind, the search and the unbind. Defaults to 10; the connect itself is not bounded by it. |
| `page_size` | The page size an RFC 2696 paged search requests. Must be in 1..=2147483647 (the LDAP INTEGER range the paged-results control can carry); out-of-range values are rejected when the configuration loads. |
| `max_entries` | The most entries one directory search or CSV batch may collect. Defaults to 1,000,000; must be positive, and zero is rejected when the configuration loads. |
| `max_file_bytes` | Maximum CSV source file size in bytes. Must be a positive `u64`; defaults to `8388608` (8 MiB). LDAP and AD ignore it. |
| `tls_insecure_skip_verify` | Skip the TLS certificate verification. This disables the server name check as well as the chain check, so it applies to the whole connection. |

For a realm whose directory is enabled, every provider, enabled or not, needs a
unique nonblank id and a supported `type` (`ldap`, `active-directory`, `csv`, or
`webhook`). Pull providers need a source in `connection.url`; webhooks do not.
The pull source-specific rules below apply when both directory and provider
are enabled. Webhook-specific settings are always validated, even when disabled.
An enabled LDAP/Active Directory provider is checked for the LDAP URL scheme and
the credential rules below; an enabled CSV provider follows the local-file rules
below instead. Disabled providers are not checked for these source-specific rules.
A bind DN that carries a control character is rejected with the credential rules.
A `csv` provider reads the historical HR workforce export from the local file
`connection.url` names instead of connecting to a directory: `url` must be a
local file path (surrounding whitespace is trimmed; a value with a `://` scheme
is rejected), and the LDAP-only
`bind_dn`, `bind_password`, `base_dn`, `page_size`, `tls_insecure_skip_verify`,
`user_search_filter`, and `attribute_mapping` settings are rejected when set to
anything but their defaults, because a CSV source would silently ignore them.
The LDAP-only `connect_timeout_seconds` likewise accepts only its default `10`
or unset for CSV; neither applies a timeout to local file reads.

Directory synchronization is a one-shot `qid-worker directory-sync` operation.
An external, deployment-owned scheduler can invoke it periodically with the
current deployed QID configuration; QID does not schedule or track these jobs.
The authenticated provider list/detail APIs expose `enabled`/`syncable` flags
to already elevated administrators; they do not schedule work. Inbound webhooks
are not polled. See [Directory Synchronization](operations.md#directory-synchronization)
for the worker and scheduler contract.

`sync.deactivate_missing` defaults to true for LDAP/AD snapshots; CSV accepts
only false or unset and never deactivates users missing from its HR event batch.
`max_entries` stays settable as the CSV record ceiling (default 1,000,000).
The CSV keeps the historical columns `external_id`, `email`, `display_name`,
`department`, `manager_external_id`, and `event` (joiner/mover/leaver); an
optional `username` column names the user when present and non-blank, otherwise
`external_id` stays the username as before. Quoted fields follow RFC 4180
(commas and line breaks inside quotes are data, `""` is an escaped quote).
Quotes may open only at field start, and after a closing quote only a comma,
record terminator, or EOF is allowed. Input must be valid UTF-8. The source is
bounded by `connection.max_file_bytes` and the whole file is validated before any write, so a
rejected row writes nothing; joiner/mover/leaver lifecycle, duplicate-ID
preflight, and mover-clear semantics stay owned by the HR importer.

### VC issuer keys

`realms[].protocols.vc.issuer_key_ref` is the exact `crypto.keyrings[].name`
(no whitespace trimming or implicit default). The selected keyring must have
that realm's `realm_id` and only the `other:vc_issuer` purpose. Missing,
ambiguous, wrong-purpose and wrong-realm references are configuration errors
in every profile. The `vc` profile requires a reference for every realm. A
realm without a reference has no VC issuer key, so runtime issuance and
verification refuse it rather than using the deployment primary signer. A configured VC issuer must uniquely identify its
realm across the deployment. Issuer identifiers are exact HTTPS strings,
including any trailing slash; the metadata URL inserts the well-known path
between the host and configured path, preserving every path segment and
trailing slash. The deployment must forward that path without rewriting or
normalizing it. `jwt_vc_json` is advertised when that realm's current VC
issuer signer uses `ES256`, `EdDSA`, or `RS256`. The opt-in `dc+sd-jwt`
configuration additionally requires `server.public_base_url` to be a valid
HTTPS URL with a host and no credentials, query, or fragment. Its `vct`
preserves the configured scheme, port and base path, trims trailing `/`, and
appends `/vc/v1/types/qid_identity/v1`; qid never rewrites HTTP to HTTPS. An
HTTP base therefore keeps the private and `jwt_vc_json` formats, omits
`dc+sd-jwt` from issuer metadata, rejects its issuance, and returns 404 for its
Type Metadata route. Symmetric issuers keep only qid's private
`qid_identity_sd_jwt` configuration (`qid_sd_jwt_vc` format).

Set `realms[].protocols.vc.credential_audience` for bearer-authorized issuance
and `realms[].protocols.vc.status_audience` for holder-authorized revocation.
Both are optional, exact, case-sensitive audience strings; configured values
must be nonempty and contain no whitespace (they are not trimmed). Omission
fails closed at the corresponding endpoint with `401 Unauthorized`; a blank
runtime target also refuses access. Public status lookup stays public.
Register each target in `protocols.oauth.resource_servers` with its resources
and scopes, as in the VC samples (`api://qid/vc` and `api://qid/vc-status`),
and request a token for the intended consumer. The decoded token audience set
must contain that consumer's configured target. A matching `resource`, realm
issuer, `qid_identity` scope, holder proof, subject or realm does not substitute
for audience authorization. Scope, sender constraints, holder ownership and
realm/issuer checks still apply independently.

`realms[].protocols.vc.max_credential_lifetime_seconds` is the
per-realm ceiling for requested VC lifetimes; it defaults to `86400`
seconds (24 hours). Issuance requests that omit `lifetime_seconds` use
`3600` seconds. A requested lifetime of `0` or more than the ceiling is
rejected before a credential is issued. This ceiling is separate from
token and refresh-token TTLs.

`realms[].protocols.vc.nonce_rate_limit_max_attempts` and
`realms[].protocols.vc.nonce_rate_limit_window_seconds` bound
unauthenticated Nonce Endpoint issuance per configured realm within one
window in each server process; both default when absent (`5000` attempts
per `300` seconds) and both must be positive when set (`0` is a
configuration error). Admission is enforced before a nonce is generated
or written to the shared cache, and a spent budget fails closed with
HTTP `429` and a generic message that names no limit, counter, or
configuration value. The issuance budget is process-local; cross-process
single-use replay protection still comes from atomic consumption of the
cached nonce at the credential endpoint. No caller-controlled network
identity (`X-Forwarded-For`, peer address) participates in the budget key.

Configure a separate deployment-level `oidc_token` keyring for the primary,
as in the VC samples. VC configurations require the selected first `oidc_token`
keyring to be deployment-level, so primary signing cannot reuse a VC-only or
realm-scoped key. Primary-key selection is otherwise unchanged (first
`oidc_token` keyring, otherwise first configured keyring); a VC reference does
not switch it.
The daemon loads each selected VC key into that realm's signing context and
publishes its public key through the existing configurable JWKS endpoint.
Configured local keyring names that map to the same key-file path (including
case-insensitive aliases) are refused at startup rather than sharing a key
accidentally. AWS KMS ES256 is available in official qidd release binaries and
in custom builds with the optional `aws-kms-signer` feature; other remote signer
transports fail closed at startup.

Credential JWTs and their payloads use the issuing realm's `issuer`, and
issuance holder proofs must use that exact identifier as their audience.
Presentation verification trusts only configured realm issuer/key pairs and
requires the stored status record to belong to that same realm. It never
fetches keys from a presented issuer URL or accepts the primary/another realm's
key as a fallback. This is local configured-issuer trust, not discovery of
external issuers or an OID4VP/HAIP conformance claim. It does not establish a
verifier transaction: `/vc/v1/presentation/verify` treats `expected_audience`
and `nonce` as caller-supplied expectations and does not track their provenance
or consumption. The application must bind them to authenticated verifier
context, preserve the exact protocol-defined verifier identifier where
required, and enforce transaction expiry, single use and replay prevention
before acting on a result; see the [HTTP API contract](http-api.md#presentation-verification-contract).

### OID4VP verifier (opt-in)

The verifier is enabled only with a valid HTTPS `server.public_base_url`,
which also determines qid's `dc+sd-jwt` Type Metadata URL. The focused
[OID4VP direct-post sample](../config/usecases/08-verifiable-credentials/oid4vp-direct-post-verifier.yaml)
shows the required issuer and verifier key references, certificate chain,
request audience, wallet-facing identity, and selected claim set.

`realms[].protocols.vc.verifier` is disabled by default. When `enabled: true`,
`POST /vc/v1/verifier/request` binds the bearer token's realm, requires only
the configured `request_audience` (sender-constrained checks still apply), and
returns a no-store HTTPS `request_uri`, the exact wallet-facing `client_id`,
plus the request `state`; `GET
/vc/v1/verifier/request/:state` serves the stored request object
(`application/oauth-authz-req+jwt`, no-store) without consuming it while its
paired result remains pending. The result is bound to the initiating
`realm_id`, OAuth `client_id` and `user_id`. The
request object is built from the fixed realm config
(`x509_san_dns` `client_id`, dedicated `other:vc_verifier` `verifier_key_ref`
plus `x5c` chain whose leaf key matches the active request signer. Valid
compressed or uncompressed SEC1 P-256 points are accepted; qid does not add CA
trust or chain validation. The remaining fixed inputs are trusted
`issuer_realm_id`, `vct`, explicit `requested_claims`
subset of `sub`/`email`/`name`, `client_metadata` with `dc+sd-jwt`
`sd-jwt_alg_values`/`kb-jwt_alg_values`, HTTPS `request_uri_base` and
`response_uri`, positive `session_ttl_seconds`, separate `request_audience`,
positive `max_presentation_bytes`, and caller-selected
`key_binding_max_age_seconds`/`clock_skew_seconds`) with fresh `state`/`nonce`
parked via the atomic OID4VP session helper. There are no deployment defaults
or arbitrary upper bounds for these policy values; client metadata selects a
nonempty subset of the implemented `ES256`, `EdDSA`, and `RS256` algorithms.
The trusted issuer realm must have its dedicated VC issuer keyring, and `vct`
must match qid's configured `dc+sd-jwt` Type Metadata URL. `POST
/vc/v1/verifier/response` accepts the `direct_post` wallet response as the
final-profile form (`state` plus a `vp_token` object whose configured DCQL
query id maps to an array containing exactly one presentation). It reads a
non-consuming session snapshot, re-checks the stored session against verifier
config, resolves the trusted issuer key and persistent status record, and
verifies the presentation with the session audience/nonce and configured
freshness policy. It then atomically commits the final outcome only if the
session and exact pending result remain live; cache errors before commit leave
the transaction retryable, and replays cannot overwrite the result. The
verified or failed result TTL never exceeds the original request `exp`. Success returns
only a small status to the wallet; the authenticated requester retrieves the
requested verified claims from `GET /vc/v1/verifier/result/:state` using the
same request audience and sender-constraint checks. Polling is non-consuming
for retry, while wallet response processing stays atomic and single-use.
Pending, verified and failed outcomes expire no later than the original
request `exp`; result responses use no-store headers and disclose no claims
to the wallet or another requester. Malformed or extra results, unknown
status, replay, missing claims, and invalid proofs fail closed. The tested
subset is initiation, signed request claims/headers, session binding,
request/result retrieval, non-consumption, expiry, response consumption,
selective claims results, and fail-closed malformed/mismatched state.

### Inbound HR webhook bindings

A `webhook` provider receives ordered lifecycle batches at
`POST /directory/v1/providers/:id/hr?realm=<realm>`. It is not a periodic
source: `qid-worker directory-sync` refuses it before constructing any LDAP
connector or reading CSV. Directory and provider `enabled` must both be true
(provider `enabled` defaults to false; the existing directory default stays
true), and the realm must have a nonblank `tenant_id`
matching the authenticated directory administrator's tenant. Provider IDs are
stable ordering domains: **never reuse an ID for a different source**.

```yaml
# Inside one configured realm (with tenant_id set):
protocols:
  directory:
    enabled: true
    providers:
      - id: workforce-events
        type: webhook
        enabled: true
        webhook:
          max_request_bytes: 8388608
          max_records: 1000000
```

`webhook.max_request_bytes` defaults to 8 MiB (8,388,608 bytes), independent of
the CSV file limit; it must be positive. The raw body is bounded
before JSON parsing. `webhook.max_records` defaults to
`MAX_DIRECTORY_SEARCH_ENTRIES` (1,000,000) and must be positive,
checked before preflight.
Omitting the `webhook` block uses those defaults. Unknown keys are rejected.
The block is rejected on non-webhook types. For webhooks, `connection`,
`sync`, and `attribute_mapping` must be omitted or equal their defaults;
non-default settings (including CSV paths, LDAP credentials, search filters,
intervals or snapshot-deactivation options) are rejected rather than ignored.
These rules hold even for an inert disabled webhook provider.

The route uses the existing elevated administrator session, not a new webhook
secret or signature protocol. See [HTTP API](http-api.md#inbound-hr-lifecycle-batches)
for the strict envelope, ordered retry contract, non-PII summaries, and failure
semantics. No queue or external delivery is involved.

An enabled LDAP/Active Directory provider's `bind_dn` and `bind_password` must both be set and non-blank, or the
bind DN must be absent and the bind password blank. A bind DN without a usable password is
an unauthenticated bind that RFC 4513 answers with success, and a password without a bind DN
would leave the search anonymous, so a provider with only one of them is rejected when the
configuration loads. A disabled provider is not checked for credentials, because no sync
reads it.

A provider's connection can ask for RFC 2696 paging with `page_size`. The
setting is a requirement on the directory, not a hint: with a page size the
search expects the PagedResults control on every page, so a directory that does
not implement RFC 2696 paging must be read without a page size. A directory
that ignores the request fails the sync rather than returning a partial result.

One search collects at most the configured `max_entries`, or 1,000,000 entries
when the configuration does not say. That default is above the
number of objects the supported directory servers are documented to hold, so an
ordinary large directory still syncs. A provider's connection raises the
ceiling with `max_entries` when its directory holds more; the setting is
rejected when the configuration loads unless it is positive.
The pages a search may fetch follow from the ceiling and the requested page
size, so a directory that keeps handing back a paging cookie fails the sync
with the bound in the error instead of running forever. The entry ceiling
bounds the number of entries qid accepts and maps, not the LDAP client's
response buffer or response bytes: ldap3 returns a fully collected response
page before qid can check its entry count. Without `page_size`, the directory's
entire response may be buffered before qid rejects an excess entry count; with
paging, the same applies to each page.

Boolean-like feature structs often accept either `true` / `false` or an object with `enabled`.

Example:

```yaml
oauth:
  dpop:
    enabled: true
    replay_cache: true
    nonce: false
```

`oauth.require_pushed_authorization_requests` is a realm's own requirement: a realm
that sets it refuses an authorization request that carries no pushed request. The
requirement is read from the realm of the client that made the request, so it
reaches the clients of that realm and no other. Beside it, the standard
[RFC 9126](https://www.rfc-editor.org/rfc/rfc9126.html) client metadata boolean
`require_pushed_authorization_requests` (default `false`) requires a pushed
request for that client only: it is set per client through dynamic client
registration, persisted with the client record, and enforced alongside the
realm-wide setting, so a flagged client is refused without `request_uri` while
an unmarked client of the same realm is unaffected. Registration or update
with this metadata is refused when the client's realm has not enabled the PAR
endpoint. The per-client list `oauth.par.required_for` was removed: the product
never read it, so a configuration that still sets it is a configuration error
naming the key.

## Authentication and Sessions

`authentication` includes:

- `passkeys.enabled`, `rp_id`, `rp_origin`, `rp_name`, `preferred`, `require_user_verification`, optional `attestation`
- `password.enabled`, `hash`, `min_length`, `max_failed_attempts`, `lockout_duration_seconds`, `max_failed_attempts_per_realm`, `argon2id`, `pepper`, `screening`
- `email_verification.ttl_seconds` (default `600`, positive) and `email_verification.max_attempts` (default `5`, positive): persisted session-bound email challenge policy. `email_verification.max_issuances_per_window` (default `5`, positive) and `email_verification.issuance_window_seconds` (default `3600`, positive) bound issuance per realm/user/purpose independently of magic-link login. All fields may be omitted independently. Admission atomically checks the current stored address and unverified owner and persists before delivery. All records created at or after `server_creation_time - issuance_window_seconds + 1` count, including consumed, expired and failed-delivery records. Backdated issuance is suppressed. At the next second after the boundary an old record stops counting. Changing the stored address does not reset the account budget; suppression sends nothing, and delivery failure does not refund admission.
- `mfa.totp.enabled`, `mfa.totp.max_failed_attempts` (default `5`, positive), `mfa.totp.failed_attempt_window_seconds` (default `300`, positive): per-account TOTP proof admission policy.
- `mfa.push.enabled` (default `false`), `mfa.push.ttl_seconds` (default `300`, positive), `mfa.push.max_attempts` (default `5`, positive), `mfa.push.max_issuances_per_window` (default `5`, positive), `mfa.push.issuance_window_seconds` (default `3600`, positive), `mfa.push.resend_cooldown_seconds` (default `30`, positive), `mfa.push.recent_reauth_seconds` (default `300`, positive), `mfa.push.max_destination_bytes` (default `1024`, positive) and `mfa.push.max_proof_bytes` (default `4096`, positive): registered-device push-MFA and enrollment limits. qid does not claim this flow is a NIST SP 800-63B-4-conforming OOB method, AAL2, or phishing-resistant authentication; see the [push assurance boundary](password-push-login.md#assurance-boundary). The login purpose issuance quota counts initial sends and admitted resends together; failures/timeouts consume admission. Resends never reset expiry or signature attempts. Cooldown uses durable last-send admission time.
  - `mfa.push.retention_seconds` (optional, positive) sets a floor for quota history independently of admission. For each realm, `qid-worker push-cleanup` takes the larger of `issuance_window_seconds` and `retention_seconds` (default `86400`). The largest result applies deployment-wide, so staging one realm can retain expired records for every realm. The cleanup limit still bounds each call.
  - Before raising a window, set `retention_seconds` at least as high as the target window in the affected realms. Upgrade or stop all cleanup workers using the old configuration: a lagging worker can delete history the updated daemon needs. Wait for cleanup to run with the new floor, then raise `issuance_window_seconds`. Raising a window only counts records not yet cleaned under the retention in effect when cleanup ran — quota history already cleaned is not resurrected. Allow a full target window for history to accumulate if needed.
- `passwordless_only`

Validation rules:

- Weak OIDC implicit and ROPC flows are rejected.
- Authorization code requires PKCE.
- If `passwordless_only` is true, passkeys must be enabled.
- Otherwise, at least one of passkeys or password must be enabled.
- A realm that disables password authentication, or that is passwordless, refuses every password login: the session API and the OIDC authorization endpoint both refuse it.
- `password.min_length` (positive, default `15`) counts Unicode code points, not UTF-8 bytes, before screening or hashing a new password. It applies to password resets, `qidc user create` and `qid-dev` seeding or replacement, not login or rehash of an existing credential. The default follows [NIST SP 800-63B-4 §3.1.1.2](https://pages.nist.gov/800-63-4/sp800-63b.html#passwordver). For realms following that guidance, use a minimum below 15 only if every password sign-in requires MFA, and never below 8.
- `password.hash` must be `argon2id`: it names the one algorithm the product creates.
- `password.max_failed_attempts`, `password.max_failed_attempts_per_realm` and `password.lockout_duration_seconds` must be at least 1.
- `password.argon2id` must be a usable cost: `time_cost` and `parallelism` at least 1, and `memory_kib` at least 8 KiB per lane.

`passkeys` names the realm's WebAuthn relying party. `enabled` states whether the realm offers the factor, `rp_id` and `rp_origin` override the relying-party ID and origin the ceremony uses, and `rp_name` names the relying party to the authenticator. Without `passkeys.attestation`, registration requests `none` and adds no attestation trust requirement. The optional typed policy below requests `direct` and requires trusted packed evidence; legacy string values such as `attestation: enterprise` remain configuration errors. `passkeys.preferred` defaults to `false` and requires `passkeys.enabled: true` when set to `true`. `passkeys.require_user_verification` defaults to `false`: passkey ceremonies then request `userVerification: preferred` and accept whatever user-verification result the authenticator performed. Set it to `true` to require user verification for every passkey ceremony: registration and both assertion flows (direct and discoverable) then request `userVerification: required`, and the server rejects any ceremony whose authenticator data lacks the user-verification flag, so a browser or authenticator that only hints at verification cannot satisfy the policy. User presence alone never counts as user verification under this policy. This declares qid's own ceremony assurance only; it claims no FIDO certification. The OIDC GET authorization endpoint's `login_required` JSON challenge includes an `authentication_methods` string array for the validated client's realm: `password` then `webauthn` by default, or `webauthn` then `password` when preferred; `email_magic_link` is appended when enabled. Only enabled methods are listed, and `passwordless_only` suppresses password even if its configuration enables it. This order is advisory for API clients, not an authentication requirement or automatic browser UI; qid provides only the explicit email-link confirmation page, not a general login UI.


To execute a login choice (default paths shown; deployments may customize them):

- `password`: POST to `/oauth2/authorize` with the original authorization request parameters in the query string and an `application/x-www-form-urlencoded` body containing `email` and `password`.
- `webauthn`: POST JSON `{"email":"..."}` to `/api/v1/:realm/auth/webauthn/auth/start`, pass the returned `challenge` options to the browser's `navigator.credentials.get`, then POST `{"email":"...","response":...}` to `/api/v1/:realm/auth/webauthn/auth/finish`. For a discoverable credential, POST `{}` to `/api/v1/:realm/auth/webauthn/discoverable/start` and POST `{"ceremony_id":"...","response":...}` to `/api/v1/:realm/auth/webauthn/discoverable/finish` instead, using the `ceremony_id` returned by the start route. Replace `:realm` with the client's realm ID. Both finish routes establish a realm browser session and return its `Set-Cookie`; retain/send that cookie when repeating the original GET `/oauth2/authorize` request to resume OIDC and receive the authorization redirect. Keep the original authorization parameters (or PAR `request_uri`), not just the subset echoed in the challenge. Session reuse still respects realm, expiry, `max_age`, and essential ACR requirements; `prompt=login` forces a new login, so do not carry it into a session-resume GET.

### Required trusted packed enrollment

`passkeys.attestation` is an optional **enrollment-only** operator trust policy.
Omit it for the default `none` request and existing registration algorithms and
behavior. When present, passkeys must be enabled, registration requests `direct`,
and finish requires the policy below as well as the ordinary caden ceremony
checks. Browsers may withhold attestation; `none`, self-attestation, other formats,
and unsupported algorithms then refuse enrollment rather than silently downgrade.
Existing credentials, authentication, discoverable login and session AMR are
unchanged: an old stored AAGUID never gains retrospective trust, and this policy
does not establish a `hwk` factor or a hardware/non-exportability claim.

Example shape under a realm's `authentication.passkeys` (replace the certificate
placeholder and validity interval before use):

```yaml
enabled: true
attestation:
  metadata:
    not_before: 1767225600  # inclusive Unix seconds
    expires_at: 1893456000  # exclusive Unix seconds
    models:
      "11111111-1111-1111-1111-111111111111":
        status: allowed     # allowed | blocked
        roots: ["<standard padded base64 DER trust-anchor certificate>"]
  limits:                  # these are the defaults; every field is optional
    evidence_bytes: 16384
    client_data_bytes: 4096
    certificates: 4
    certificate_bytes: 4096
    models: 128
    roots_per_model: 4
```

The inline metadata is trusted **because the operator controls the configuration**,
not because qid verifies a FIDO Metadata Service signature. There is no network,
file-provider, MDS fetch, certificate AIA fetch or system-root fallback. Supply
curated roots only for the corresponding authenticator model; sharing a broad root
across models broadens the authority trusted to assert those models. Model IDs
must be unique canonical lower-case, hyphenated 16-byte AAGUIDs. Metadata must have
an ordered validity interval and nonempty bounded models and roots, with valid
base64 DER certificates usable by webpki's runtime trust-anchor extraction and
positive limits. `blocked` models still require roots
in configuration, but cannot enroll. At **finish**, current time must be in
`[not_before, expires_at)` and the signed AAGUID must select an `allowed` model.
Missing/unknown/blocked models, stale/not-yet-valid metadata and any trust failure
refuse enrollment without a credential write and consume the one-use ceremony.
Start is not a freshness guarantee. Update configuration and restart through the
normal deployment procedure before the metadata expires.

The intentionally narrow trusted profile supports **packed x5c with ES256/P-256**
statement and certificate-chain signatures only. The leaf must be X.509 v3, have
nonempty subject C (syntactically two uppercase ASCII letters, without ISO country
registry membership validation), O and CN, exactly one OU equal
to `Authenticator Attestation`, and explicit BasicConstraints `CA=false`.
KeyUsage, if present, must include digitalSignature on the leaf and keyCertSign
on every supplied intermediate. EKU must be absent on all supplied certificates
(including empty or malformed EKU, which is rejected); no standardized packed EKU
OID is assumed. Unlike generic packed attestation, this profile **requires** the
noncritical FIDO AAGUID certificate extension, containing exactly a DER OCTET STRING
of 16 bytes equal to the signed authenticator-data AAGUID. Otherwise valid packed
evidence lacking this extension is deliberately not trusted by this profile.

qid uses non-TLS webpki path validation to the selected model's configured pins
and independently verifies the exact `authData || SHA256(clientDataJSON)` statement
with the parsed leaf SPKI. It checks certificate validity, CA/path-length/name
constraints and unknown critical extensions in the path. A configured root is a
**trust anchor, not a path member**: its self-signature, expiration, CA flag and
path-length are not inferred to be chain constraints. The operator is responsible
for pin authorization and retirement. Send the leaf followed by intermediates in
x5c, not roots. Neither CRL/OCSP nor MDS status revocation is claimed: metadata
expiry/model blocking controls new enrollment only, not existing credentials or
sessions. Use credential/session administration for those.

Limits are independent ceilings, not truncation. The encoded attestation object
and client-data lengths are checked before base64 decode/CBOR allocation; chain
count and each DER size are checked before certificate work. Metadata model/root
counts and root DER sizes are validated at configuration load. The default bounds
leave room above the generated test fixture (about 0.5 KiB leaf, 0.4 KiB intermediate,
1.2 KiB attestation object and 138-byte client data) without an unbounded chain or
metadata set. Raise limits only for a measured deployment need. There is no
per-request filesystem work; the active service borrows the realm policy.

Enrollment uses the existing cookie-authenticated
`POST /api/v1/:realm/auth/webauthn/start` (`{"email":"..."}`) and
`POST /api/v1/:realm/auth/webauthn/finish` (`{"user_id":"...","response":...}`)
routes. Both the browser session and user must belong to the request realm.
The built-in admin overview can use these same routes after password sign-in to
enroll a passkey before the existing elevation step; registration itself does
not grant a role or admin elevation. There is no separate trusted-enrollment
endpoint.

### Password policy

Password login enforces two kinds of limits:

- **Account lockout** is shared through the repository. After `max_failed_attempts`
  consecutive failures, even the correct password is refused for
  `lockout_duration_seconds`. Concurrent failures count separately. A successful
  login or expiration of the lock starts a fresh count. Profile edits do not
  clear lockouts. If the login address or credential changes during verification,
  retry with the current credentials.
- **Process-local limits** are shared by the session API and OIDC authorization
  endpoint, not across daemon instances. Within the same window the realm
  allows `max_failed_attempts_per_realm` failures. Before credential work,
  admission counts both failures and in-flight logins against the address limit
  (`max_failed_attempts`) and realm limit. Success releases its admission.
  Exhausted limits return `429` without password verification. Restarting the
  daemon clears these local counts, not the repository's account lockouts.

The realm's `argon2id` cost applies to creation and reset. Login verifies with
the stored parameters and upgrades an imported or differently costed credential
on success. Configure pepper keys explicitly as described below.

### Prospective-password screening

`authentication.password.screening` is opt-in per realm. Omit it for no screening
and **no network request**; omission never selects a public service. When present,
configure at least one source. For example, under `authentication.password`:

```yaml
screening:
  # SHA-256 of the exact UTF-8 bytes of "password"; replace/extend for your policy.
  sha256_hex:
    - "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
  # Optional HIBP-compatible endpoint base, explicitly chosen by the operator:
  # range_url: https://range.example.com/range/
  on_unavailable: deny
  timeout_ms: 3000
  max_retries: 0
  retry_delay_ms: 250
  max_response_bytes: 1048576
```

`sha256_hex` defaults to an empty list. Entries must be exactly 64 ASCII hex
characters (case-insensitive). qid hashes exact UTF-8 password bytes with SHA-256:
no trimming, Unicode normalization or pepper. The list is an immutable per-context
set; configuration changes require rebuilding the context/restarting the process.
There is no watcher, cache or background fetch, and a finite list is not a
completeness or password-strength guarantee.

`range_url` defaults to absent. It must be HTTPS with a host and no credentials,
query or fragment. qid appends the first **five uppercase SHA-1 hex characters**
as one path segment and compares the remaining 35 hex characters locally. It
sends `Add-Padding: true`; zero-count response entries are padding, not matches.
Only the prefix is transmitted, never the full digest, plaintext, identity or
reset token. This reduces disclosure but is not anonymity: the selected service
can observe the prefix, caller address and timing. Choose a trusted endpoint and
control egress accordingly. Redirects and automatic HTTP-client retries are disabled.
`max_retries` defaults to **0**: one attempt per prospective password unless a
local hit already rejects it. Set it to the number of additional attempts allowed
after transient transport, timeout or body-read errors, or HTTP 429/5xx responses.
`retry_delay_ms` defaults to **250**; qid waits this fixed delay between attempts
(zero is allowed). It does not retry valid positive/negative results, malformed or
oversized payloads, redirects or other HTTP statuses. Exhaustion uses
`on_unavailable`. One immutable HTTP client is reused per realm context. No
request or raw service error/body/URL is logged by screening.

`timeout_ms` defaults to **3000** (per attempt, including body) and
`max_response_bytes` to **1048576** (1 MiB); both must be positive. The byte limit
is enforced while reading chunks, including responses without Content-Length.
Attempts run sequentially and discard response buffers before waiting/retrying;
retry count does not multiply retained response memory. Total screening latency
can grow with the configured attempts and intervening delays.
Timeout, transport/TLS errors, non-2xx responses, oversized bodies and malformed
range entries are unavailable-source outcomes. Range lines are `35-hex:count`,
with an unsigned decimal count; a valid positive match rejects even if another
entry is malformed. `on_unavailable` is `deny` by default, returning the existing
503 service-unavailable classifier (`storage_error`) with the sanitized message
`password screening unavailable`. Explicit `allow` continues on source failure;
it never overrides a positive match from either source. Every listed password
returns the same source-independent 400 `password_not_allowed` message. Neither
refusal counts as a failed login or identifies an account/source.

Screening runs **before hashing/storage** for reset consumption, `qidc user create`
and qid-dev new-user seeding or `--replace-password`. A refused reset leaves the
proof unconsumed and the old credential intact for retry; CLI/dev refusal leaves
no partial new user and does not overwrite an incumbent. Existing dev users are
not screened without replacement. **Login and verified-password progressive
rehash are never screened**: an already stored password remains usable if later
listed. Embedders must install resolved realm contexts before serving configured
screening; a missing context fails closed. Use `PasswordCredentials::prepare` for
prospective passwords, not the low-level `hash` used for verified rehash.

### Realm password pepper

Peppering is disabled by omission. To enable it, configure an active key ID and
all keys still needed to verify existing credentials under `authentication.password`:

```yaml
pepper:
  active: key2
  keys:
    key1: { env: PASSWORD_PEPPER_OLD }
    key2: { file: /run/secrets/password-pepper-key2 }
```

Each source is exactly one `env` name or `file` path, never an inline secret.
`QID_` is reserved for configuration overrides; use other environment names for
secret references. Relative file paths are relative to the process working
directory. Files are read as bytes **verbatim**, including trailing newlines;
environment values must be UTF-8. Provision a nonempty, independently generated
secret for each realm and key, restrict file/environment access, and distribute the
same keys to every instance that serves that realm. There is no vault adapter.
IDs must be nonempty and fit in **8 UTF-8 bytes**,
the native Argon2 `keyid` limit. The active ID must exist in `keys`.

qidd resolves **all** configured keys before storage seeding or serving and keeps
one zeroizing credential context per realm for its process lifetime. Missing,
unreadable, empty or invalid sources fail startup, including retained keys. CLI
user creation and dev seeding resolve before account writes; login rehashes and
atomic password reset use the same owner as ordinary creation. Embedded HTTP
servers must install `resolve_password_contexts` on `SharedState.password_credentials`
before serving; configured realms without an installed context fail closed. No
secret bytes are included in credential hashes, persisted configuration, audit
records or resolver errors. Treat the referenced files/environment and their
backups as secret storage independent of the identity database.

New credentials use Argon2id's native secret input and a standard PHC `keyid`
selector (base64-encoded ID), preserving the configured Argon2 costs. A tagged hash
uses **only** its selected key: unknown, missing or wrong keys fail authentication;
there is no unpeppered fallback or search through other keys. Untagged supported
Argon2id/PBKDF2 imports still verify normally and migrate on successful login to
the active key and current realm cost. A retained older key likewise migrates to
the active key. Unconfigured deployments retain ordinary unpeppered behavior.

To rotate, provision a **new ID and new bytes**, retain old keys, set the active ID
to the new one, and restart all instances together. Sources are snapshotted, **not
hot-reloaded**; changing a file or environment value does not rotate a running
process. Keep old keys until their credentials have migrated or been reset.
Never change bytes under an existing ID: old credentials then fail. Removing a
required key, or removing the entire pepper configuration, makes its tagged
credentials unusable; it never downgrades them to unpeppered verification. Restore
the required key or perform an authorized password reset to recover. Existing
backups may still need old keys even after live credentials have migrated.


### Delivered email magic-link login

`realms[].authentication.email_magic_link` enables standalone passwordless primary
email authentication. It is **disabled by default** and uses the shared
`server.notification` transport (HTTPS delivery adapter or configured SMTP). An
enabled realm is rejected at configuration validation without that provider or
without an HTTPS `server.public_base_url` with a host and no credentials, query or
fragment. Missing runtime transport still fails closed. OIDC's real login-method
listing advertises `email_magic_link` only in enabled realms. The send and verify
POSTs remain under qid's CSRF protection; browser initiation must be same-origin
with qid, or use a same-origin proxy. No cross-device or client redirect flow is
provided. This does not enable
or replace MFA, satisfy high-assurance requirements, or change password, passkey
or TOTP policy. Sessions carry ACR `urn:qid:acr:email_magic_link` and AMR `email`.

| Setting | Default | Valid values |
| --- | --- | --- |
| `enabled` | `false` | Boolean |
| `ttl_seconds` | `600` | positive |
| `max_attempts` | `5` | positive |
| `max_issuances_per_window` | `5` | positive |
| `issuance_window_seconds` | `3600` | positive |

Send accepts only an email selector; delivery uses the resolved account's exact
stored nonempty, verified email. Every eligible, unknown, disabled, suppressed or
failed-delivery send returns the same generic `202` body. Rolling issuance is
atomic per realm/account/purpose, includes failed deliveries and persists across
restarts; attempts and one-use redemption are atomic too. Interactive notification
capacity is bounded by `server.notification.max_concurrent_deliveries`. Shared
Signals use a separate callback pool with the same capacity. No in-process
challenge map or additional
rate limiter is used.

Send sets/reuses `__Host-qid_email_magic_binding`, a random 32-byte browser cookie
with HttpOnly, Secure, SameSite=Lax, Path=/ and a renewed one-hour Max-Age. That
name is reserved when enabling this feature. Outstanding links share the existing
well-formed binding; clearing/losing the cookie invalidates them. The email tells
the user to open the link in **the same browser**, then explicitly confirm. An
invalid, missing or malformed browser binding does not spend token attempts or
consume the token; reopen the email link in the initiating browser or restart
sign-in there. Links use only the configured HTTPS
`server.public_base_url` (including any path
prefix) and configured verify route (absolute path, substituting the realm), never
request Host or forwarding headers. ID and
32-byte secret are placed in `#challenge_id.token`, not a query string. The
self-contained GET landing page immediately clears the fragment from history,
uses a per-response nonce CSP with no third-party assets, no-store/no-referrer,
and sends a same-origin POST only on button click. GET never logs in, including
email scanner GETs. JavaScript is required for this confirmation page.

Only a versioned pair of domain-separated, length-prefixed SHA-256 digests is
stored in the existing challenge hash field (`ml2:<binding digest>:<token digest>`).
Each proof binds the immutable challenge identity. Storage checks binding first;
only the correct binding spends a persisted attempt on a wrong token (including a
malformed token) or on successful one-use redemption. Legacy combined hashes fail
closed; request a new link after an upgrade. Redemption requires the current
exact verified email, realm, purpose/channel, binding, server-time expiry and
remaining attempt budget. Invalid/replayed credentials fail uniformly. Only
successful atomic redemption regenerates the browser session and sets its
configured session cookie; subsequent session/cookie failure does not restore
the consumed challenge. Adapter acceptance is never authentication, and provider
errors/content and delivery secrets are not logged by these routes. Successful
delivery acceptance is audited separately from authentication; acceptance is not
verification or login. Protect mail and configure adapters not to disclose
delivery content.

`server.paths.auth_email_magic_link_send` and
`server.paths.auth_email_magic_link_verify` customize the routes. Each requires
exactly one `:realm` segment and otherwise literal URL-safe, nonempty path
segments (no wildcards, other parameters, dot segments, query or fragment); route
values must remain unique.


### SMS recovery policy

`authentication.mfa.sms_recovery` is disabled by default. Enabling it requires
`server.notification` and a credential/query/fragment-free HTTPS
`server.public_base_url`. The shared notification transport must have an HTTPS
adapter that accepts `channel: "sms"`; SMTP remains email-only. No additional
provider registry or credentials are introduced.

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | Offer the explicit recovery flow only |
| `destinations` | `{}` | Operator-enrolled account ID → international phone number, scoped to this realm |
| `ttl_seconds` | `300` | Code lifetime (positive seconds) |
| `max_attempts` | `5` | Durable attempts per challenge (positive) |
| `max_issuances_per_window` | `5` | Durable realm/account/recovery-purpose issuance budget (positive) |
| `issuance_window_seconds` | `3600` | Rolling issuance window (positive seconds) |

Operators must verify destination ownership out of band **before** enrolling an
account in `destinations`, protect this configuration as personal data, and remove
or update entries when ownership changes. Phone numbers use `+` followed by 8–15
ASCII digits. Request bodies cannot enroll or override destinations; generic user
profile attributes and unverified phone claims are not trusted. Removing or
changing the configured destination invalidates outstanding challenges. All
serving instances must use the same configuration and shared durable repository.
The old `mfa.sms.enabled` key remains a configuration error.

### Other MFA factors

`mfa.totp.enabled` states whether the realm offers the TOTP factor, and every path that performs the factor honours it: a realm that does not enable TOTP refuses enrolment, confirmation and challenges on the routes and refuses the `qidc totp enroll` command, while a realm that enables it performs them. The switch is off by default, so a realm offers TOTP only when it says so. `mfa.totp.max_failed_attempts` bounds how many TOTP proof attempts one account may spend within `mfa.totp.failed_attempt_window_seconds`: enrolment confirmation and primary authentication share one account-keyed budget per realm, admit each proof for a known account before code verification, and refuse with `429` once the budget is spent, before verification, step consumption, enrolment activation or session creation. Wrong, malformed and replayed codes spend the budget; only a proof that verifies and wins the step claim gives its admission back. The budget never resets just because the 30-second code step rolls over. The limiter is process-local memory: restarting the process clears the counts, counts are not shared between processes or hosts, and there is no claim of distributed protection. A realm that spans more than one process or host must not rely on this budget to stop a coordinated guess spread across them. The preflight check requires TOTP or passkeys for high-risk audiences and reports the factors the realm can actually use; push does not change that preflight policy. `mfa.sms.enabled` remains rejected as an unknown key; it never enabled a working factor. The distinct, default-disabled `mfa.sms_recovery` configuration now provides explicit account recovery, not ordinary primary login or a push approval (see [SMS recovery](password-push-login.md#sms-recovery)). TOTP, passkeys (WebAuthn), and opt-in push-MFA have separate enrollment and authentication contracts. Push MFA is disabled by default and applies to password-based login only; an account with an active push registration cannot fall back to password-only session or authorization-code issuance, even if push is disabled or delivery is unavailable. Enabling push also requires an HTTPS `server.public_base_url`, the shared notification transport, and a configured HTTPS notification adapter that accepts the `push` channel; SMTP providers are email-only. Provider acceptance never counts as approval. Enrollment requires recent account-bound reauthentication through an existing configured method and proof of the new device key. See [registered push MFA](password-push-login.md). Email magic-link login is a separate passwordless primary authentication method, not MFA (see above). A TOTP credential carries its own digits and period from the moment it is enrolled. A client certificate is a client authentication method (`tls_client_auth`) and a TLS trust decision (`server.tls.client_ca`); it is not a realm MFA factor, so the realm configuration has no client-certificate switch.

`sessions` includes browser cookie name, SameSite, idle/absolute timeout, refresh token rotation, and reuse detection. `sessions.browser.cookie_name` must be an RFC 10025 cookie-name token beginning with the case-sensitive `__Host-` prefix; the suffix remains configurable so realms can use distinct names. Qid issues it with `Secure; Path=/` and no `Domain`, allowing browsers to enforce the host-only cookie scope and reject attempts by sibling subdomains to set a same-named domain cookie. `sessions.browser.same_site` must be exactly `Strict`, `Lax` or `None`; both settings are checked at load time because the session API writes them verbatim into the Set-Cookie header, so an embedded separator or extra cookie attribute is a configuration error. The refresh path always rotates the refresh token on every use, and a superseded or concurrently redeemed token always revokes the whole token family. `refresh_tokens.rotation` states that behaviour and cannot be turned off: a configuration that disables it is an error, because the product has no mode without rotation. `refresh_tokens.reuse_detection` names the mode the product enforces and accepts only `revoke_family`; any other mode is a configuration error.

## PEP Registrations and Policy

`pep_registrations` declares external PEP identities that may receive qid assertions or call qid decision endpoints. A registration can represent qpx, Envoy, NGINX, HAProxy, a service mesh, an API gateway, a custom reverse proxy, or another enforcement component.

`pep_registrations.enabled` decides whether the realm serves its registrations at all. The switch is off unless the configuration sets it, so a realm that lists registrations without enabling them serves none of them: the decision, assertion and AuthZEN endpoints authenticate no PEP of that realm, and the PAR and OAuth mTLS paths accept no PEP metadata of that realm. The registrations stay declared, so a deployment can turn the serving off and on again without rewriting them.

Important rules:

- Registration names must be unique per realm.
- Global PEP audiences must be unique.
- `decision.fail_policy` is `deny` by default and accepts only `deny` or `allow`; `edge-pep` deployments require `deny`.
- Assertion TTL must not exceed 300 seconds.
- Enabled `edge-pep` deployments must have at least one enabled realm with registrations.
- The implemented `auth.active_method` is currently `bearer_jwt`.
- Body claims from a PEP are assertions to verify, not authentication truth.
- Credential-bound registration identity, audience, replay protection, and capability checks are the trusted basis.

Capabilities declare the qid effects a PEP says it can accept. They do not remove the PEP's responsibility to validate and enforce its own local policy. qid should return only effects within the registration capabilities; the PEP must still reject unsupported or malformed effects fail-closed.

A registration carries the audience it is identified by, the effects it accepts in `capabilities[].effect`, the maximum lifetime of the assertions qid issues for it in `assertion.ttl_seconds`, how qid answers when it cannot decide in `decision.fail_policy`, the decision cache in `decision.cache`, and the credential the PEP authenticates with in `auth`, where `auth.active_method` names the method - only `bearer_jwt` is implemented - and `auth.replay_protection`, `auth.token_max_age_seconds` and `auth.clock_skew_seconds` bound the presented token. `decision.fail_policy` is `deny` unless the configuration says otherwise, and any other value is a load-time error. The default keeps every evaluation failure fail-closed with HTTP 403. Opt-in `allow` applies only after successful PEP authentication and only when evaluation itself returns an internal or storage error: qid then answers a normal HTTP 200 `allow` with the stable `fail-open` decision/policy identity, `ttl_ms=0`, `cacheable=false`, no obligations, and a low-cardinality `qid_proxy_pep_decision_fail_open_total` increment. It emits an audit log and appends a minimal realm-scoped record to the hash-chained audit store; neither carries error text or credentials. If the repository append fails, qid preserves the configured allow result and increments `qid_audit_append_failures_total`. For file storage, persistence timing follows `storage.file.flush_mode`: `immediate` flushes durably before returning, while `interval_ms(N)` retains its configured flush window. Normal PEP decisions do not append a repository audit record. Malformed input, authentication, bearer/audience/binding/replay, configuration/policy, unsupported mandatory capability/obligation, and explicit policy outcomes stay fail-closed under `allow` exactly as under `deny`, and `edge-pep` deployments always require `deny`. qpx keeps traffic enforcement; qid only answers the decision. `auth.key_rotation` and `auth.http_message_signatures` were removed from that block: a configuration that sets either is a load-time error naming it. The endpoints are served at the server paths `server.paths.pep_decision`, `server.paths.authzen_evaluation`, `server.paths.authzen_evaluations` (`evaluations` boxcar limit `server.paths.authzen_evaluations_max`, default `100`), `server.paths.authzen_search_subject`, `server.paths.authzen_search_resource` and `server.paths.authzen_search_action` (search default and maximum page size `server.paths.authzen_search_max`, default `100`; per-request search evaluation budget `server.paths.authzen_search_scan_max`, default `1000`, bounding evaluations per page; subject search fetches up to `scan_max + 1` distinct identifiers per branch (the two branches of the requested canonical type) and keeps at most that many after merging and deduplicating to detect continuation even for short or empty pages) and `server.paths.assertion`; a registration does not name its own endpoint, and the assertion qid issues is signed with the realm's `pep_assertion` keyring and returned in the response body.

The decision cache block names how long the cache may keep a decision: `positive_ttl_seconds` for a decision the request proceeds on and `negative_ttl_seconds` for one the product refuses or defers - a quarantine is a refusal, and the decision response reports it as `deny`. A lifetime of zero keeps that class of decision out of the cache, and a registration that names no lifetime keeps the product defaults of 30 seconds for a positive decision and 5 seconds for a negative one. The `ttl_ms` of a decision response is the lifetime the registration asks for, so the PEP and qid hold the decision for the same time.

Policy bundles are declared with:

```yaml
policy:
  default_decision: deny
  bundles:
    - name: authenticated-read
      source: policies/authenticated-read.json
      mode: enforce
```

`qidd` supports local policy bundle files at startup. Remote `http://` and `https://` bundle sources are rejected during daemon startup.

A realm may configure at most one bundle with `mode: enforce`; config validation
rejects more than one because qid resolves one active policy bundle per realm.
Combine multiple rule sets that must apply together into one native JSON bundle.
At startup `qidd` refuses when storage holds an active policy bundle that differs
from the realm's single `mode: enforce` entry (or when configuration declares
none), naming the stored record and requiring the operator either to restore the
matching configuration entry or explicitly remove or deactivate the stored record;
startup neither silently keeps nor deletes it.

When no rule matches, the bundle's own `default_decision` applies; a realm
without a configured bundle falls back to the realm `policy.default_decision`
(`deny` unless configured). Unknown decision names are rejected at startup,
and absent risk or authentication-age evidence never satisfies a rule — not
even under negation.

A bundle is read strictly: an unknown key in the bundle, in a rule, in a
condition, or in an expression is an error naming that key, a malformed
expression is an error naming the key and its expected shape, an unknown
condition field or operator is an error naming it, and a condition whose
operator or value does not fit the field's type is rejected naming the field
and operator. Text fields support `equals`/`==`, `contains`/`has`,
`in`/`member_of`, `like`/`matches`; numeric fields support `equals`/`==`,
`in`/`member_of`, `lt`/`<`, `gt`/`>`, `gte`/`>=`, and `lte`/`<=`. The
`in`/`member_of` value is a scalar or non-empty list of matching scalars, and
`*` in `like`/`matches` matches any sequence of characters across every value
of a multi-valued field. A typo cannot silently drop a rule's conditions or
disable a forbid rule.

Condition fields (each also accepts an optional `context.` prefix):

| Field | Aliases | Kind |
| --- | --- | --- |
| `groups` | `group` | text list |
| `roles` | `role` | text list |
| `entitlements` | `entitlement` | text list |
| `posture` | `device.posture` | text list |
| `acr` | `auth.acr` | text |
| `auth_age_seconds` | `auth.age_seconds` | number |
| `risk_score` | `risk.score` | number |
| `resource.host` | — | text |
| `resource.action` | — | text |
| `subject_id` | `subject`, `principal` | text |
| `device_id` | `device.id` | text |
| `pep_registration` | `pep.registration` | text |

## Observability

`observability.logs.format` selects how the daemon writes its local logs: `json` (the default) or `text`. Any other value is a configuration error naming the key.

`observability.metrics.listen` defaults to `127.0.0.1:9464`. It must be a valid socket address and cannot bind to all interfaces.

`observability.tracing` optionally exports **spans** to an OTLP/gRPC collector; it does not export logs or metrics. The endpoint is omitted by default, so no exporter is started. For example:

```yaml
observability:
  tracing:
    endpoint: http://127.0.0.1:4317
    service_name: qidd
    scheduled_delay_ms: 5000
    export_timeout_ms: 3000
    max_queue_size: 2048
    max_export_batch_size: 512
```

`endpoint` must be an absolute HTTP or HTTPS URL without credentials, query, or fragment. HTTPS uses the system's native root certificates. `service_name` defaults to `qidd`; the scheduled delay defaults to 5000 ms, export timeout to 3000 ms, queue size to 2048 spans, and batch size to 512 spans. Timing values and sizes must be positive, and the batch size cannot exceed the queue size. `RUST_LOG` filters both local logs and spans; without a valid value the filter defaults to `info`.

OTLP export is an opt-in build capability: build qidd with `cargo build -p qidd --features otel-otlp`. If `endpoint` is configured in a binary built without that feature, startup fails instead of silently ignoring the setting. The exporter uses a bounded batch queue and is flushed and shut down with the daemon.

Audit events are not configured here. They are stored in the audit store of the configured primary repository, scoped to their realm and chained by hash, and the admin API exports them as JSONL.

Metrics should stay low-cardinality. User IDs, email addresses, raw host/path values, tokens, and selected header values do not belong in labels.

## Ops

`ops` includes:

- `cache`: disabled/redis/valkey-style cache config.
- `cluster`: cluster ID, region, node ID, leader lease TTL, and the `multi_region_active_active` declared topology label (not validated active-active HA or leader election).
- `backup`: `enabled` plus the declared external backup target `object_store_uri` and expected schema version `migration_version` (not evidence a backup ran).
- `cleanup.file_protocol_state_interval_seconds`: interval in `1..=86400` seconds for qidd's bounded cleanup of expired push records, access tokens, OIDC authorization continuations, device grants and CIBA grants while it owns a file store (default `60`).
- `cleanup.file_protocol_state_batch_limit`: maximum expired records per protocol and interval (default `100`, range `1..=1000`).
- `emergency.read_only`: restore/orchestration interlock used by restore planning/execution, not daemon-enforced read-only.

Backup enabled requires both `object_store_uri` (declared external target) and `migration_version` (expected schema version).

Active-active requires `cluster_id`, `region`, and `node_id`; the flag only labels intended topology.

The `cluster`, `backup` and `emergency` settings are configuration declarations: they do not validate active-active HA, run a backup, or enforce daemon read-only.

## Validation Commands

```sh
cargo run --bin qidc -- --config config/qid.example.yaml check
cargo run --bin qidc -- --config config/qid.example.yaml plan
scripts/check-config-samples.sh
```

`qidc check` prints JSON with `status`, `summary`, and individual checks. Warnings remain visible; errors fail daemon preflight.
