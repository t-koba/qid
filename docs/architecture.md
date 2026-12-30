# Architecture

qid is a Rust 2024 workspace for an identity and control plane. It is intentionally larger than a single protocol daemon: qid combines IdP, authorization server, federation, lifecycle, policy, risk, audit, and operations surfaces behind one canonical configuration model.

## Product Boundary

qid's primary architecture is an identity and control plane. qpx is the most complete sister-product PEP, while the same qid-owned protocol and decision surfaces apply to other enforcement points.

| Area | qid owns | PEP/proxy/gateway owns |
| --- | --- | --- |
| Identity | users, service accounts, devices, workloads, organizations | consumes trusted identity context |
| Authentication | passkeys, password fallback, MFA, sessions, step-up | redirects, challenges, or blocks according to qid decisions |
| Authorization | OAuth/OIDC tokens, introspection, revocation, policy decisions | applies allow/deny/effects to traffic |
| Lifecycle | SCIM, HR/LDAP/AD sync, app provisioning, deprovisioning | uses trusted qid lifecycle state as enforcement input |
| Policy | RBAC/ABAC/ReBAC/PBAC inputs, risk, audit, decision TTL | enforces local policy and mapped effects |
| Data plane | consumes derived enforcement/audit context | observes protocol facts and executes routing, TLS behavior, caching, mirroring, packet capture, HTTP/3/MASQUE, and enforcement |

This boundary lets qid remain the identity/control plane and lets each PEP remain the enforcement plane.

## Runtime Planes

qid is organized around five planes:

| Plane | Responsibility |
| --- | --- |
| Authentication | login, passkeys/WebAuthn, MFA, recovery, session and refresh handling, adaptive risk. |
| Authorization Server | OAuth/OIDC token issuance, client auth, PAR/RAR, DPoP, mTLS, introspection, revocation, FAPI-related behavior. |
| Federation | SAML IdP/SP support, inbound OIDC/SAML/social broker, OpenID Federation, FedCM. |
| Lifecycle | SCIM server/client, directory sync, HR-driven joiner/mover/leaver flows, device and workload records. |
| Policy and Edge | policy evaluation, AuthZEN-style access checks, generic PEP decision, signed assertions, captive portal binding, audit correlation. |

The Authentication plane and Policy/Edge plane are deliberately decoupled. A PEP decision path should not need to perform browser login or lifecycle synchronization on the hot path.

## Startup Flow

```mermaid
flowchart LR
    Config["YAML/TOML config + QID_* env"] --> Core["qid-core QidConfig"]
    Core --> Validate["strict validation + profile obligations"]
    Validate --> Plan["RuntimePlan"]
    Storage["qid-storage AnyRepository"] --> State["SharedState"]
    Crypto["qid-crypto Keyring/Signer"] --> State
    Plan --> State
    State --> Qidd["qidd Axum router"]
    Qidd --> Protocols["IdP / AS / Federation / Lifecycle / PDP APIs"]
    Qidd --> NetAAA["optional RADIUS/RADIUS-TLS listeners"]
```

`qidd` starts in this order:

1. `QidConfig::from_files` loads config files, `include` entries, and `QID_` environment overrides.
2. `QidConfig::validate` rejects unknown fields, validates cross-field rules, and applies profile obligations.
3. `RuntimePlan::from_config` builds a normalized runtime view.
4. `qid-diagnostics` builds preflight reports; errors stop startup.
5. `qid-storage::AnyRepository::connect` opens a file store or SQL backend.
6. Configured realms, static clients, and local policy bundles are seeded into storage without silently overwriting drift.
7. Local signing keys and workload CA material are loaded or generated under `qid-state/` when needed.
8. The Axum router is assembled from enabled protocol/config surfaces.
9. In the `network-aaa` profile, configured RADIUS authentication/accounting/RADIUS-TLS listeners and the optional CoA listener are started. CoA/Disconnect requests receive NAKs because qid does not apply NAS session changes; when `eap_tls` is enabled, enabled authentication transports (UDP, RADIUS/TLS, or both) use one bounded EAP-TLS coordinator per realm.

## Crate Map

| Crate | Responsibility |
| --- | --- |
| `qid-core` | Canonical config, domain models, tenant/realm types, OAuth/JWT helpers, errors, runtime plan. |
| `qid-storage` | Repository traits, file-backed JSON store, SQL store, migrations. |
| `qid-crypto` | JWK/JWT, password hashing, TOTP/HOTP, AEAD, JWE, PKI, keyrings, signer readiness. |
| `qid-tls` | TLS 1.3 protected-record primitives; RFC 8448-verified reader; not a handshake or transport. |
| `qid-http` | Security headers, CORS, CSRF, HTTP Message Signatures, rate limiting. |
| `qid-observability` | Logging, metrics, audit helpers, OpenMetrics/syslog helpers. |
| `qid-diagnostics` | Config, profile, storage, ops, and network readiness checks. |
| `qid-oidc` | OIDC discovery, authorization (including PAR), userinfo, logout, WebFinger, Shared Signals Framework. |
| `qid-oauth` | Token, introspection, revocation, device flow, CIBA, DCR, DPoP, mTLS, private_key_jwt, token-exchange helpers (GNAP parse/serialize helpers only, not wired). |
| `qid-session` | Password auth, browser sessions, refresh, WebAuthn/passkeys, TOTP, push enrollment and password-plus-push completion. |
| `qid-mfa` | MFA factor primitives. |
| `qid-saml` | SAML metadata, SSO/SLO, artifact, XMLDSig, encryption, and strict signed SOAP AttributeQuery with realm-local SP trust and subject lookup. |
| `qid-scim` | SCIM 2.0 server surface and outbound reconcile helpers. |
| `qid-directory` | LDAP/AD connectors, directory routes, sync logic, filter handling. |
| `qid-federation` | Inbound OIDC/SAML/social broker, OpenID Federation discovery and trust-chain validation. |
| `qid-resource` | Device registry, FedCM, CIAM, SPIFFE/workload identity routes. |
| `qid-proxy` | Generic PEP decision/AuthZEN, PEP assertion, authenticated captive-portal session binding. |
| `qid-policy` | Native policy engine and policy models. |
| `qid-risk` | Risk scoring and `/risk/v1/evaluate`. |
| `qid-iga` | Entitlements, access packages, grants, JIT privilege, reviews, certifications, ReBAC, findings. |
| `qid-vc` | Credential issuance, status and presentation verification with selective-disclosure, mdoc, HAIP and bitstring helpers. |
| `qid-network` | RADIUS wire authentication and RADIUS/TLS transport; EAP-TLS framing, Rustls conversation, and replay-safe RADIUS State coordination used by qidd's UDP and RADIUS/TLS authentication listeners; QUIC helpers. |
| `qid-admin` | Admin REST API, tenant/SaaS objects, audit export/verification, key rotation planning, policy simulation. |
| `qid-ops` | Backup/restore planning, cache keys, key rotation plans, cluster/cache operations. |
| `qidd` | HTTP daemon and runtime assembly. |
| `qidc` | Operator/control CLI. |
| `qid-worker` | Async jobs for audit, SIEM, notifications, directory sync, key rotation. |
| `qid-sync` | Lifecycle sync helper for HR/LDAP/dynamic groups. |
| `qid-agent` | Endpoint posture and workload identity registration helper. |
| `qid-dev` | Local development bootstrap and optional sister-product smoke helper. |
| `qid-migrate` | SQL migration plan/execution tool. |
| `xtask` | Repository gates and maintenance tasks. |

The workspace also contains three test/build-support members that carry no
product responsibility: `qid-oauth-token-tests` and `qid-test-support-tests`
hold shared test code, and `qid-dev-deps` pins the common features of shared
dependencies for development and test builds.

## PEP Integration

qid exposes provider-neutral PEP surfaces:

| Surface | Purpose |
| --- | --- |
| Signed assertion | qid issues a short-lived signed identity/context assertion to a registered PEP audience. |
| Trusted headers | qid-originated headers can be used only inside a tightly controlled trust boundary. |
| mTLS/workload identity | qid issues or verifies workload/device identity material used by services or PEPs. |
| AuthZEN-style evaluation | Generic access evaluation for systems that only need subject/resource/action decisions. |
| PEP decision | Richer low-latency PDP contract for proxies/gateways that need challenge, local response, header, routing, rate-limit, tunnel/inspect, audit, or cache hints. |

PEP registration is a qid trust record for an external enforcement point. qid validates the credential-bound PEP identity, audience, replay state, and declared capabilities. Request-body declarations such as edge name, route, realm, audience, or capability are checked against the authenticated registration; they are not trusted by themselves.

A realm serves its PEP registrations only while it enables them. A realm that leaves `pep_registrations.enabled` off serves none of them: the decision, assertion and AuthZEN endpoints authenticate no PEP of that realm, and the PAR and OAuth mTLS paths accept no PEP metadata of that realm. The switch is off unless the configuration sets it.

qid does not ingest arbitrary traffic bodies for normal authorization. PEP decision inputs are headers, connection metadata, identity context, device/workload posture, destination labels, and capability declarations. If a deployment needs content-aware inspection, that result should be produced by the data plane or a DLP component and passed to qid as a derived label.

## Runtime State

`qidd` derives its state directory from the parent directory of the primary config file and appends `qid-state`.

Typical files:

- `signing-key.pem` / `signing-key.pub.pem` for the default ES256 signer.
- `signing-key-<keyring>-<alg>.pem` for configured local keyrings.
- `signing-key-<keyring>-ES256.pem.enc` and `signing-key-<keyring>-ES256.pub.ca.pem` for each realm's workload CA. CA private keys require the configured protector; they never enter JWT JWKS. Legacy `workload-ca.pem` / `workload-ca-key.pem` stop startup non-destructively (see [CA custody](configuration.md#workload-ca-custody)).

`qidd` supports local signing by default and AWS KMS ES256 keyrings when built
with the optional `aws-kms-signer` feature. The KMS transport accepts only
`aws-kms://` key IDs, aliases, or KMS ARNs; it binds the configured public JWK
to `GetPublicKey` and verifies each DER signature before returning JOSE bytes.
SDK I/O runs on a dedicated runtime to preserve the synchronous signer API
without nesting runtimes. Other KMS providers, HSMs, and PKCS#11 transports
remain unsupported.

## Storage Architecture

`AnyRepository` chooses a backend from the configured storage URL:

- URLs starting with `sqlite:` or `postgres:` use `SqlRepository`.
- Any other value is treated as a path for `FileRepository`.

SQL repositories run migrations on connect. Repository traits are split by domain: realm, user, client, session, token, credential, SCIM, IGA, ReBAC, VC, workload, audit, SaaS, and SSF.

A client id is unique within a realm, so the authorization server resolves the client of a request across the realms the deployment configures with one storage read (`find_clients_by_client_id`), which the SQL backend answers from an index on `(client_id, realm_id)`. A client id that names a client in more than one configured realm is ambiguous and serves no request, so the creation paths refuse it: the daemon's seeding, the dynamic registration and the CLI each name the realm that already holds the id. The storage holds the uniqueness: a client whose client id the realm already holds is refused, so no creation path can leave a realm with two clients of one client id.

## HTTP Assembly

`qidd` installs the core health/readiness/JWKS, OIDC/OAuth, admin, session, directory, risk, IGA, middleware, metrics, CSRF, CSP, HSTS, security header, and CORS surfaces required by the configured profile. Authenticated CAPPORT binding control routes are conditional on `network_aaa.capport`; the RFC 8908 status API stays at the enforcement point, which observes network admission.

Optional route surfaces are enabled from config:

- PEP assertion and decision routes when a realm has enabled PEP registrations.
- SAML routes when any realm enables SAML.
- SCIM routes when any realm enables SCIM.
- FedCM routes when any realm enables FedCM.
- Federation broker routes when any realm enables federation.
- PAR route when any realm enables PAR.
- SSF routes for `edge-pep` or PEP registrations.
- Workload/SPIFFE routes only in the `workload` profile.
- VC routes only in the `vc` profile.

## Configuration as Contract

Most config structs use `serde(deny_unknown_fields)`. Unknown keys are rejected instead of ignored, making sample drift and typos visible during validation.

The daemon treats configured realms, static clients, and policy bundles as declarative startup state. It creates missing records, but it does not overwrite records that differ from config. An operator applies an intentional policy change with the explicit, atomic `qidd policy apply --realm <id>` maintenance command while writers are stopped; startup remains fail-closed on unapproved drift.

qid is still pre-stable, so internal legacy aliases and compatibility shims are not part of the architecture. Canonical config, API paths, and data shapes should be updated directly rather than shadowed by old forms.
