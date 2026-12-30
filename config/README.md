# qid config samples

`qid` configuration samples are organized by use case. Every file under
`config/usecases/` is intended to be a standalone `QidConfig` document that can
be loaded with `qidc --config <file> check`.

## How to use this folder

- Start with `config/usecases/01-getting-started/`.
- Move to the directory that matches the deployment goal.
- Replace hostnames, listen addresses, storage URLs, credentials, key paths, and `realms[].pairwise_subject_secret` used by SAML persistent NameID.
- Most samples use the file-backed JSON repository and write per-sample state
  under `config/usecases/data/runtime/` so different use cases do not collide
  when `qidd` seeds realms, clients, and policy bundles.
- `config/usecases/01-getting-started/local-dev.yaml` includes a minimal
  password-backed user in `config/usecases/data/01-getting-started/local-dev.json`
  for immediate local inspection. The sample password is `change-me`.
- RDB examples are kept in `config/usecases/10-storage-and-ops/`: use
  `sqlite-file.yaml` for local SQLite and `postgres-url-env.yaml`,
  `multi-region-active-active.yaml`, or `valkey-cache.yaml` for Postgres-backed
  deployments.
- Keep `observability.metrics.listen` on loopback unless the daemon is protected
  by a separate network boundary.
- `qidd` consumes local native JSON policy bundles only. Keep bundle sources
  as paths relative to the config file location (bare or `file://`) or as
  absolute paths; an external fetcher must materialize any remote bundle to a
  local file before startup because `http(s)` sources are rejected at startup
  and reported as errors by `qidc check`. For an intentional policy change,
  stop all `qidd` writers and run `qidd --config <file> policy apply --realm <id>`;
  ordinary startup still refuses stored/config drift, and the maintenance command
  does not hot-reload a running daemon.

The current validator accepts production profiles only. Use `oidc` for the
smallest interoperable OIDC authorization-code deployment, then move to
`edge-pep`, `fapi`, `enterprise`, `ciam`, `workload`, `vc`, `network-aaa`, or
`high-assurance` when the corresponding protocol surface is configured.

## Use-case index

### 01-getting-started

- `minimal-oidc.yaml`: smallest useful config with one realm.
- `local-dev.yaml`: localhost-only developer config.
- `oidc-web-app.yaml`: confidential web app using authorization code + PKCE.
- `oidc-spa-pkce.yaml`: public SPA using authorization code + PKCE.
- `multi-realm-baseline.yaml`: workforce and customer realms on one issuer host.

### 02-application-sign-in

- `device-flow-tv.yaml`: TV / CLI device authorization flow.
- `ciba-poll-client.yaml`: CIBA poll-mode client.
- `ciam-customer-identity.yaml`: CIAM sign-in with FedCM, consent, identity proofing, and social login.
- `passkeys-with-password-fallback.yaml`: passkeys with password fallback.
- `passwordless-passkeys-only.yaml`: passkey-only realm.
- `totp-admin-step-up.yaml`: TOTP-only admin step-up (`urn:qid:acr:totp` / `totp`), not phishing-resistant or password-plus-TOTP; explicitly lower assurance than the WebAuthn default.
- `client-certificate-authentication.yaml`: client certificate authentication for a privileged realm.
- `enterprise-webauthn-passkeys.yaml`: managed workforce passkeys.
- `password-policy-lockout.yaml`: the realm's Argon2id cost and lockout limits.
- `browser-session-and-refresh-rotation.yaml`: browser and refresh token lifetimes.

### 03-api-and-service-access

- `api-resource-introspection.yaml`: protected API with JWT introspection.
- `machine-to-machine-client-credentials.yaml`: service-to-service client.
- `mtls-confidential-client.yaml`: certificate-bound confidential API client.
- `dpop-sender-constrained-api.yaml`: DPoP sender-constrained API.
- `par-rar-authorization-details.yaml`: PAR and RAR for structured consent.
- `token-exchange-delegation.yaml`: OAuth token exchange / on-behalf-of delegation.
- `jwt-bearer-assertion-grant.yaml`: external JWT assertion bridge.
- `revocation.yaml`: token revocation (RFC 7009) and refresh-token reuse response; PEPs poll introspection, lifecycle push uses SCIM event subscriptions.
- `dynamic-client-registration-controlled.yaml`: guarded DCR without open registration.
- `fapi2-baseline.yaml`: complete FAPI-style profile baseline.
- `fapi2-payments-high-risk.yaml`: high-risk payments API with sender constraint.
- `high-assurance-remote-signers.yaml`: high-assurance profile with remote signer metadata.
  The aliases and JWK coordinates are placeholders; `qidc check` validates
  structure only. Running with AWS KMS requires real key IDs/JWKs, AWS SDK
  region and credentials, and a `qidd` build with `aws-kms-signer`.

### 04-federation-and-sso

- `saml-idp-service-provider.yaml`: SAML IdP service provider registration.
- `inbound-oidc-broker.yaml`: inbound OIDC identity provider.
- `inbound-saml-broker.yaml`: inbound SAML identity provider.
- `saml-to-oidc-migration.yaml`: legacy SAML coexistence while moving apps to OIDC.
- `domain-home-realm-discovery.yaml`: domain-based inbound IdP routing for partner portals.

### 05-lifecycle-and-provisioning

- `active-directory-sync.yaml`: LDAP / Active Directory sync.
- `multi-directory-authority.yaml`: multiple LDAP / AD authorities during coexistence or consolidation.
- `hr-driven-jml.yaml`: HR-driven joiner / mover / leaver lifecycle feeds.
- `scim-provisioning.yaml`: SCIM with core User/Group and the Enterprise User extension only.
- `enterprise-workforce-suite.yaml`: workforce lifecycle suite with SCIM, SAML, and LDAPS directory authority.

### 06-edge-access-policy

- `edge-pep-qpx-pep-decision.yaml`: edge PEP profile exercised with the qpx sister-product sample.
- `zero-trust-access-gateway.yaml`: complete edge PEP profile for ZTNA-style access gateways.
- `pep-assertion.yaml`: PEP assertion issuance in the OIDC profile.
- `device-bound-pep-assertion.yaml`: device-aware PEP assertions for endpoint agents.
- `authzen-policy-bundles.yaml`: AuthZEN endpoint path with policy bundles.
- `policy-dry-run-rollout.yaml`: enforce + dry-run policy rollout.
- `http-message-signatures-rotation.yaml`: multiple HTTP Message Signature keys.

### 07-workload-and-device-identity

- `spiffe-workload-svid.yaml`: workload profile with SPIFFE Workload API, SVIDs, RATS/EAT, and short-lived credentials.
- `kubernetes-service-account-token-exchange.yaml`: Kubernetes service account to workload credential exchange.
- `cloud-workload-federation.yaml`: cloud workload identity federation into qid-issued SVIDs.
- `cicd-deployment-bot.yaml`: short-lived deployment automation tokens.
- `mcp-agent-workload.yaml`: MCP-type resource indicator pattern for a SPIFFE workload agent using token exchange (no MCP conformance claimed).

### 08-verifiable-credentials

- `oid4vci-jwt-vc-json.yaml`: VC profile issuing OID4VCI 1.0 `jwt_vc_json` and qid-private `qid_sd_jwt_vc` credentials. With its valid HTTPS public base and ES256 issuer, it also advertises opt-in `dc+sd-jwt` (`qid_identity_dc_sd_jwt`) with draft-28 Type Metadata; wallets select the configuration explicitly. Per-credential status and revocation use `GET /vc/v1/status/:credential_id` and `POST /vc/v1/status/:credential_id/revoke`; presentation verification at `/vc/v1/presentation/verify` remains qid-private. No full OID4VCI, OID4VP, or HAIP conformance is claimed.
- `oid4vp-direct-post-verifier.yaml`: opt-in OID4VP `x509_san_dns` signed-request, DCQL, and `direct_post` verifier for qid-issued `dc+sd-jwt`; uses a sample public certificate chain that must be replaced together with the dedicated verifier signer, with wallet trust provisioned separately. The sample requests only `email`; no full OID4VP or HAIP conformance is claimed.
- `verifier-presentation-only.yaml`: verifier-oriented qid-private presentation verification via `/vc/v1/presentation/verify` only; this sample configures no OID4VP verifier (`oid4vp-direct-post-verifier.yaml` does).
- `issuance-revocation-status-list.yaml`: qid-private credential issuance, per-credential status lookup (`GET /vc/v1/status/:credential_id`) and revocation (`POST /vc/v1/status/:credential_id/revoke`). A realm with a VC issuer signer also serves the realm-signed Status List Token at `GET /vc/v1/status-list/:realm_id`; only the bundled W3C bitstring status-list helpers are round-trip utilities, as noted in `docs/standards.md`.

### 09-network-access

- `radius-eap-tls.yaml`: network-aaa profile with RADIUS/TLS, EAP-TLS material, CAPPORT session-binding control, accounting, and directory authority. EAP-TLS runs on each enabled authentication transport through one bounded per-realm coordinator; provision an explicit leaf-certificate fingerprint-to-user mapping (the empty default denies all) and validate the separately provisioned files with `qidc check`. The tested OCSP peer boundary is documented in [development](../docs/development.md#independent-radius-eap-tls-ocsp-peer).
- `captive-portal-oidc-bridge.yaml`: OIDC profile with only the CAPPORT session-binding control flag enabled. It does not configure a RADIUS listener or require EAP-TLS material.

### 10-storage-and-ops

- `sqlite-file.yaml`: local SQLite state in `target/tmp`.
- `postgres-url-env.yaml`: primary store URL from an environment variable.
- `valkey-cache.yaml`: Valkey-backed ops and storage cache.
- `multi-region-active-active.yaml`: declared multi-region topology label (not validated HA).
- `backup-readiness.yaml`: declared external backup target and expected schema version.
- `emergency-read-only.yaml`: restore/orchestration interlock (not daemon-enforced read-only).

### 11-observability-debug

- `json-logs.yaml`: JSON logs with an explicit metrics listener.
- `text-logs.yaml`: plain-text logs with an explicit metrics listener.
- `metrics-loopback.yaml`: explicit loopback metrics listener.

OTLP/gRPC span export is opt-in with `observability.tracing.endpoint` and a
`qidd --features otel-otlp` build. See [operations](../docs/operations.md#optional-otlp-tracing)
for configuration, defaults and shutdown/outage behavior. The examples leave it disabled.

### 12-composition

- `multi-realm-ciam-and-workforce.yaml`: workforce and customer realm composition.
- `edge-pep-plus-fapi-api.yaml`: PEP registration plus FAPI-style API realm.

### 13-operator-governance

- `breakglass-admin-approval.yaml`: reason-required admin elevation with approval and break-glass.
- `delegated-admin-step-up.yaml`: delegated operations console with step-up and directory-backed operator groups.

### 99-test-fixtures

- `minimal-e2e.yaml`: small deterministic fixture.
- `policy-bundle-e2e.yaml`: fixture with local policy bundle.

## Validation

```bash
scripts/check-config-samples.sh
```

The script validates `config/qid.example.yaml` and every YAML file below
`config/usecases/`. It treats configuration load failures and `qidc check`
errors as failures, while leaving operational warnings visible in the generated
report.
