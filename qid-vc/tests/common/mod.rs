//! Shared OID4VP/OID4VCI integration-test support.
//!
//! Every OID4VP integration test binary compiles this module into itself, so
//! each binary uses a subset of the helpers below.

#![cfg(test)]
// Helpers are shared piecemeal across the test binaries; an item unused in one
// binary is still live in another.
#![allow(dead_code)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    jwt::{Audience, JwtClaims, Signer},
    models::{User, VcCredentialStatusRecord},
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{Jwk, LocalSigner, jwk::generate_es256};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::OnceCell;
use tower::ServiceExt;
use x509_cert::{Certificate, der::Decode};

pub const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
pub const ISSUER_CREDENTIAL_AUDIENCE: &str = "api://qid/vc";
pub const HOLDER_CLIENT_ID: &str = "wallet-client";
pub const REQUEST_URI_BASE: &str = "https://id.example.com/vc/v1/verifier/request";
pub const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";
pub const VERIFIER_DNS: &str = "verifier.example.com";
pub const RESPONSE_URI: &str = "https://verifier.example.com/direct_post";
pub const VCT: &str = "https://id.example.com/vc/v1/types/qid_identity/v1";
pub const ISSUER: &str = "https://id.example.com/realms/issuer";

pub fn test_client_metadata() -> serde_json::Value {
    serde_json::json!({
        "vp_formats_supported": {
            "dc+sd-jwt": {
                "sd-jwt_alg_values": ["ES256"],
                "kb-jwt_alg_values": ["ES256"],
            }
        }
    })
}

/// The verifier settings the OID4VP test binaries vary.
#[derive(Clone, Copy)]
pub struct VerifierLimits {
    pub session_ttl_seconds: u64,
    pub max_presentation_bytes: usize,
}

impl Default for VerifierLimits {
    fn default() -> Self {
        Self {
            session_ttl_seconds: 600,
            max_presentation_bytes: 65_536,
        }
    }
}

pub fn verifier_config(x5c: Vec<String>, limits: VerifierLimits) -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].id = "verifier".to_string();
    config.realms[0].issuer = "https://id.example.com/realms/verifier".to_string();
    let mut issuer_realm = config.realms[0].clone();
    issuer_realm.id = "issuer".to_string();
    issuer_realm.issuer = ISSUER.to_string();
    issuer_realm.protocols.vc.verifier = qid_core::config::VcVerifierConfig::default();
    issuer_realm.protocols.vc.issuer_key_ref = Some("vc-issuer".to_string());
    issuer_realm.protocols.vc.credential_audience = Some(ISSUER_CREDENTIAL_AUDIENCE.to_string());
    config.realms.push(issuer_realm);
    config.realms[0].protocols.vc.verifier = qid_core::config::VcVerifierConfig {
        enabled: true,
        client_id: Some(CLIENT_ID.to_string()),
        verifier_key_ref: Some("vc-verifier".to_string()),
        x5c,
        issuer_realm_id: Some("issuer".to_string()),
        vct: Some(VCT.to_string()),
        requested_claims: vec!["email".to_string()],
        client_metadata: Some(test_client_metadata()),
        request_uri_base: Some(REQUEST_URI_BASE.to_string()),
        response_uri: Some(RESPONSE_URI.to_string()),
        session_ttl_seconds: Some(limits.session_ttl_seconds),
        request_audience: Some(REQUEST_AUDIENCE.to_string()),
        max_presentation_bytes: Some(limits.max_presentation_bytes),
        key_binding_max_age_seconds: Some(300),
        clock_skew_seconds: Some(60),
    };
    config.crypto.keyrings = vec![
        qid_core::config::KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        qid_core::config::KeyringConfig {
            name: "vc-verifier".into(),
            realm_id: Some("verifier".into()),
            purposes: vec!["other:vc_verifier".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        qid_core::config::KeyringConfig {
            name: "vc-issuer".into(),
            realm_id: Some("issuer".into()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
    ];
    config
}

/// Ephemeral CA chain plus leaf key: root -> intermediate -> leaf.
///
/// The leaf carries the verifier SAN and its key signs the request object, so
/// the `x5c` leaf always matches the active signer without committing any
/// private key. The wallet pins the returned root explicitly.
pub fn ephemeral_verifier_chain() -> (String, Vec<String>, Vec<Certificate>) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
    let mut root_params = rcgen::CertificateParams::new(vec!["qid-test-root.example".to_string()])
        .expect("root params");
    root_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "qid test root CA");
        dn
    };
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let root_cert = root_params.self_signed(&root_key).expect("root self-sign");

    let inter_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("inter key");
    let mut inter_params =
        rcgen::CertificateParams::new(vec!["qid-test-intermediate.example".to_string()])
            .expect("inter params");
    inter_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "qid test intermediate CA");
        dn
    };
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let inter_cert = inter_params
        .signed_by(&inter_key, &root_cert, &root_key)
        .expect("inter sign");

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let mut leaf_params =
        rcgen::CertificateParams::new(vec![VERIFIER_DNS.to_string()]).expect("leaf params");
    leaf_params.distinguished_name = {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, VERIFIER_DNS);
        dn
    };
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &inter_cert, &inter_key)
        .expect("leaf sign");

    let private_pem = leaf_key.serialize_pem();
    let x5c = vec![
        STANDARD.encode(leaf_cert.der()),
        STANDARD.encode(inter_cert.der()),
        STANDARD.encode(root_cert.der()),
    ];
    let trusted = vec![Certificate::from_der(root_cert.der()).expect("root der")];
    (private_pem, x5c, trusted)
}

pub struct HolderKeys {
    pub private_pem: String,
    pub cnf_jwk: serde_json::Value,
}

pub fn ephemeral_holder() -> HolderKeys {
    let generated = generate_es256("wallet-holder").expect("holder key");
    let jwk = &generated.public_jwk;
    let mut public = serde_json::Map::new();
    public.insert(
        "kty".to_string(),
        serde_json::Value::String(jwk.kty.clone()),
    );
    if let Some(crv) = &jwk.crv {
        public.insert("crv".to_string(), serde_json::Value::String(crv.clone()));
    }
    if let Some(x) = &jwk.x {
        public.insert("x".to_string(), serde_json::Value::String(x.clone()));
    }
    if let Some(y) = &jwk.y {
        public.insert("y".to_string(), serde_json::Value::String(y.clone()));
    }
    let public_jwk_json = serde_json::Value::Object(public);
    HolderKeys {
        private_pem: generated.private_pem,
        cnf_jwk: public_jwk_json,
    }
}

pub async fn issue_request_token(state: &SharedState<SqlRepository>, user: &User) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        "verifier-client",
        &user.realm_id,
        &["openid".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&[REQUEST_AUDIENCE.to_string()]),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: Some(util::now_seconds()),
            acr: None,
            amr: Some(&["pwd".to_string()]),
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();
    access_token
}

pub async fn issue_holder_credential_token(
    state: &SharedState<SqlRepository>,
    user: &User,
) -> String {
    let audience = vec![ISSUER_CREDENTIAL_AUDIENCE.to_string()];
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        HOLDER_CLIENT_ID,
        &user.realm_id,
        &["qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&audience),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: Some(util::now_seconds()),
            acr: None,
            amr: Some(&["pwd".to_string()]),
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();
    access_token
}

pub async fn fetch_c_nonce(app: &Router, uri: &str) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body["c_nonce"]
        .as_str()
        .expect("c_nonce present")
        .to_string()
}

/// OID4VCI proof JWT for the real `credential` route: `typ
/// openid4vci-proof+jwt` with the holder JWK in the header, signed by the
/// ephemeral holder key. The `iss` is the holder access-token client id and
/// the `aud` is the issuer realm identifier.
pub fn oid4vci_proof_jwt(
    holder_private_pem: &str,
    header_jwk: &serde_json::Value,
    nonce: &str,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer as _},
        pkcs8::DecodePrivateKey as _,
    };
    let signing_key = SigningKey::from_pkcs8_pem(holder_private_pem).unwrap();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "openid4vci-proof+jwt",
        "jwk": header_jwk,
    })
    .to_string();
    let payload = serde_json::json!({
        "iss": HOLDER_CLIENT_ID,
        "aud": ISSUER,
        "iat": util::now_seconds(),
        "nonce": nonce,
        "jti": format!("proof-{}", ulid::Ulid::new()),
    })
    .to_string();
    let signing_input = format!(
        "{}.{}",
        B64.encode(header.as_bytes()),
        B64.encode(payload.as_bytes())
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{sig}",
        sig = B64.encode(signature.to_bytes())
    )
}

pub struct Fixture {
    pub issuer_signer: Arc<LocalSigner>,
    pub holder_signer: LocalSigner,
    pub holder_jwk: Jwk,
    pub credential_id: String,
    pub status_endpoint: String,
    pub subject: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub fn test_x5c() -> Vec<String> {
    vec![
        "MIIBszCCAVqgAwIBAgIUIm/owUhxriBTeLA3+V8nLArFH+wwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAwWhcNMzYxMjA4MTczMTAwWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jdDByMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIFrKqV+HCsl6A5RG4fLGQT8OmwW893AXBceg0+aySPpyAiAGO9R92XXLi+dBa07lRMQ0XaS7mlMsFe8FEoMeG0TIwA==".to_string(),
        "MIIBdDCCASagAwIBAgIUSvX7Tf61YFx62hN25n+6nd2jN5YwBQYDK2VwMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMB4XDTI2MTIxMTE3MzEwMVoXDTM2MTIwODE3MzEwMVowHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wKjAFBgMrZXADIQD/+eSOmxZBfSzmrqpyCcqxtaBCV5Rz0svui5nBmxzTAKN0MHIwHQYDVR0OBBYEFO2JGWY8H2k6neYYK7y6FiuHw2gqMB8GA1UdIwQYMBaAFO2JGWY8H2k6neYYK7y6FiuHw2gqMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wBQYDK2VwA0EAxtwOfKAEF8yyeIMpkJBhbO7eRBF4/0fIPa+TYtAiGhe1nO3JJ6JwKcCdFO0axuKviSnWZuNEvr4wHgjYHm+yBA==".to_string(),
    ]
}

pub fn holder_cnf(holder: &Jwk) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "kty".to_string(),
        serde_json::Value::String(holder.kty.clone()),
    );
    if let Some(crv) = holder.crv.clone() {
        map.insert("crv".to_string(), serde_json::Value::String(crv));
    }
    if let Some(x) = holder.x.clone() {
        map.insert("x".to_string(), serde_json::Value::String(x));
    }
    if let Some(y) = holder.y.clone() {
        map.insert("y".to_string(), serde_json::Value::String(y));
    }
    serde_json::Value::Object(map)
}

pub fn salt_for(label: &str) -> String {
    let hash = util::sha256(format!("response-test-salt-{label}").as_bytes());
    util::base64_url_encode(&hash[..16])
}

pub fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in pairs {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

pub fn live_status(fixture: &Fixture) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: fixture.credential_id.clone(),
        realm_id: "issuer".to_string(),
        subject: fixture.subject.clone(),
        issuer: ISSUER.to_string(),
        status_list_uri: fixture.status_endpoint.clone(),
        issued_at: fixture.issued_at,
        expires_at: fixture.expires_at,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    }
}

/// Per-test SQLite database seeded from a migrated schema template.
///
/// This module is compiled into every test binary, so each binary migrates
/// the schema once through its own `OnceCell` while every `TestDb` keeps an
/// isolated database file.
pub struct TestDb {
    pub repo: SqlRepository,
    dir: tempfile::TempDir,
}

impl TestDb {
    pub async fn new() -> Self {
        Self::with_schema_sidecar_check(false).await
    }

    /// Credential-endpoint tests additionally assert that closing the schema
    /// template leaves no SQLite sidecar files behind.
    pub async fn new_with_sidecar_check() -> Self {
        Self::with_schema_sidecar_check(true).await
    }

    async fn with_schema_sidecar_check(check_sidecars: bool) -> Self {
        static SCHEMA: OnceCell<Vec<u8>> = OnceCell::const_new();
        let schema = SCHEMA
            .get_or_init(|| async {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("schema.db");
                let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
                    .await
                    .unwrap();
                let migration = repo.migrate().await;
                repo.close().await;
                migration.unwrap();
                if check_sidecars {
                    for suffix in ["-wal", "-shm", "-journal"] {
                        let mut sidecar = path.as_os_str().to_os_string();
                        sidecar.push(suffix);
                        assert!(
                            !std::path::Path::new(&sidecar).try_exists().unwrap(),
                            "closed SQLite schema template retained sidecar {suffix}"
                        );
                    }
                }
                let bytes = std::fs::read(path).unwrap();
                dir.close().unwrap();
                bytes
            })
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        std::fs::write(&path, schema).unwrap();
        let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
            .await
            .unwrap();
        Self { repo, dir }
    }

    /// Clones in router state share this pool; close it after all requests/tasks.
    pub async fn close(self) {
        self.repo.close().await;
        self.dir.close().unwrap();
    }
}

pub fn claim_value(name: &str, subject: &str) -> serde_json::Value {
    match name {
        "sub" => serde_json::Value::String(subject.to_string()),
        "email" => serde_json::Value::String("holder@example.com".to_string()),
        "name" => serde_json::Value::String("Holder User".to_string()),
        _ => unreachable!("unsupported test claim"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_presentation(
    fixture: &Fixture,
    disclosed: &[&str],
    audience: &str,
    nonce: &str,
    kb_iat: u64,
    holder_signer: Option<&LocalSigner>,
    issued_at: u64,
    expires_at: u64,
) -> String {
    let mut disclosures = Vec::new();
    let mut digests = Vec::new();
    for name in disclosed {
        let value = claim_value(name, &fixture.subject);
        let salt = salt_for(name);
        let disclosure_json = format!(
            "[{}, {}, {}]",
            serde_json::to_string(&salt).unwrap(),
            serde_json::to_string(name).unwrap(),
            serde_json::to_string(&value).unwrap()
        );
        let disclosure = util::base64_url_encode(disclosure_json.as_bytes());
        digests.push(util::sha256_base64url(disclosure.as_bytes()));
        disclosures.push(disclosure);
    }
    disclosures.sort();
    digests.sort();
    let mut extra = HashMap::new();
    extra.insert(
        "vct".to_string(),
        serde_json::Value::String(VCT.to_string()),
    );
    extra.insert(
        "cnf".to_string(),
        serde_json::json!({ "jwk": holder_cnf(&fixture.holder_jwk) }),
    );
    extra.insert(
        "qid_status".to_string(),
        serde_json::json!({
            "credential_id": fixture.credential_id,
            "status_endpoint": fixture.status_endpoint,
        }),
    );
    extra.insert(
        "_sd_alg".to_string(),
        serde_json::Value::String("sha-256".to_string()),
    );
    extra.insert(
        "_sd".to_string(),
        serde_json::Value::Array(
            digests
                .iter()
                .map(|d| serde_json::Value::String(d.clone()))
                .collect(),
        ),
    );
    let issuer_claims = JwtClaims {
        iss: Some(ISSUER.to_string()),
        sub: None,
        aud: None,
        exp: Some(expires_at as usize),
        nbf: Some(issued_at as usize),
        iat: Some(issued_at as usize),
        jti: None,
        extra,
    };
    let issuer_jwt = fixture
        .issuer_signer
        .sign_with_typ(&issuer_claims, "dc+sd-jwt")
        .unwrap();
    let mut sd_part = format!("{issuer_jwt}~");
    for disclosure in &disclosures {
        sd_part.push_str(disclosure);
        sd_part.push('~');
    }
    let sd_hash = util::sha256_base64url(sd_part.as_bytes());
    let mut kb_extra = HashMap::new();
    kb_extra.insert(
        "nonce".to_string(),
        serde_json::Value::String(nonce.to_string()),
    );
    kb_extra.insert("sd_hash".to_string(), serde_json::Value::String(sd_hash));
    let kb_claims = JwtClaims {
        iss: None,
        sub: None,
        aud: Some(Audience::Single(audience.to_string())),
        exp: None,
        nbf: None,
        iat: Some(kb_iat as usize),
        jti: None,
        extra: kb_extra,
    };
    let signer = holder_signer.unwrap_or(&fixture.holder_signer);
    let kb_jwt = signer.sign_with_typ(&kb_claims, "kb+jwt").unwrap();
    format!("{sd_part}{kb_jwt}")
}

/// Creates the `verifier` and `issuer` realms the OID4VP verifier tests run
/// against.
pub async fn create_verifier_realms(repo: &SqlRepository) {
    let tenant: qid_core::tenant::TenantId = "tenant-1".into();
    for realm in ["verifier", "issuer"] {
        let realm_id: qid_core::tenant::RealmId = realm.into();
        repo.create_realm(
            &tenant,
            &realm_id,
            &format!("https://id.example.com/realms/{realm}"),
            Some(&format!("{realm} realm")),
        )
        .await
        .unwrap();
    }
}

/// Verifier router, state and fresh wallet-facing credential fixture.
pub struct VerifierApp {
    pub app: Router,
    pub state: Arc<SharedState<SqlRepository>>,
    pub fixture: Fixture,
}

/// Registers the verifier, issuer and holder signers in shared state, builds
/// the verifier router with `limits` applied and a fresh credential record.
pub async fn verifier_app(repo: Arc<SqlRepository>, limits: VerifierLimits) -> VerifierApp {
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = verifier_config(test_x5c(), limits);
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    let verifier_key = generate_es256("vc-verifier").unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(
            LocalSigner::from_ec_pem("vc-verifier", verifier_key.private_pem.as_bytes()).unwrap(),
        ),
    );
    let issuer_key = generate_es256("vc-issuer").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-issuer", issuer_key.private_pem.as_bytes()).unwrap());
    state
        .vc_issuer_signers
        .insert("issuer".into(), issuer_signer.clone());
    let holder = generate_es256("test-holder").unwrap();
    let holder_signer =
        LocalSigner::from_ec_pem("test-holder", holder.private_pem.as_bytes()).unwrap();
    let now = util::now_seconds();
    let credential_id = format!("cred-{}", ulid::Ulid::new());
    let fixture = Fixture {
        issuer_signer,
        holder_signer,
        holder_jwk: holder.public_jwk,
        credential_id: credential_id.clone(),
        status_endpoint: format!("https://id.example.com/vc/v1/status/{credential_id}"),
        subject: "holder-user".to_string(),
        issued_at: now,
        expires_at: now + 3600,
    };
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    VerifierApp {
        app,
        state,
        fixture,
    }
}

/// Verifier/issuer realms, users, signers and router shared by the wallet
/// interop tests. The caller keeps `db` alive for the test's lifetime and
/// closes it at the end.
pub struct VerifierFixture {
    pub state: Arc<SharedState<SqlRepository>>,
    pub app: Router,
    pub verifier_user: User,
    pub holder_user: User,
    pub db: TestDb,
}

pub async fn verifier_fixture(
    config: qid_core::config::QidConfig,
    verifier_pem: &str,
) -> VerifierFixture {
    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
    create_verifier_realms(&repo).await;
    let verifier_user = User {
        id: "verifier-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("verifier@example.com".to_string()),
        email_verified: true,
        display_name: Some("Verifier User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&verifier_user).await.unwrap();
    let holder_user = User {
        id: "wallet-holder".to_string(),
        realm_id: "issuer".to_string(),
        email: Some("holder@example.com".to_string()),
        email_verified: true,
        display_name: Some("Holder User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&holder_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.vc_verifier_signers.insert(
        "verifier".into(),
        Arc::new(LocalSigner::from_ec_pem("vc-verifier", verifier_pem.as_bytes()).unwrap()),
    );
    let issuer_key = generate_es256("vc-issuer").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-issuer", issuer_key.private_pem.as_bytes()).unwrap());
    state
        .vc_issuer_signers
        .insert("issuer".into(), issuer_signer.clone());
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    VerifierFixture {
        state,
        app,
        verifier_user,
        holder_user,
        db,
    }
}

pub const NONCE_URI: &str = "/vc/v1/nonce/realms/issuer";
pub const DC_SD_JWT_CONFIGURATION_ID: &str = "qid_identity_dc_sd_jwt";

/// Wallet credential from qid's real OID4VCI nonce and credential routes
/// with the fresh ephemeral holder key and a valid proof.
pub async fn issue_holder_credential(
    state: &SharedState<SqlRepository>,
    app: &Router,
    holder: &HolderKeys,
    holder_user: &User,
) -> String {
    let holder_token = issue_holder_credential_token(state, holder_user).await;
    let c_nonce = fetch_c_nonce(app, NONCE_URI).await;
    let proof = oid4vci_proof_jwt(&holder.private_pem, &holder.cnf_jwk, &c_nonce);
    let credential_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {holder_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": DC_SD_JWT_CONFIGURATION_ID,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let credential_response = app.clone().oneshot(credential_request).await.unwrap();
    assert_eq!(credential_response.status(), StatusCode::OK);
    let credential_bytes = credential_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let credential_json: serde_json::Value = serde_json::from_slice(&credential_bytes).unwrap();
    let compact = credential_json["credentials"][0]["credential"]
        .as_str()
        .expect("compact credential")
        .to_string();
    assert!(compact.contains('~'), "dc+sd-jwt compact uses ~ separators");
    compact
}

/// The wallet-facing values of a verification request initiated through
/// qid's real request endpoint.
pub struct Initiation {
    pub request_uri: String,
    pub client_id: String,
    pub state: String,
}

pub async fn initiate_verification(
    state: &SharedState<SqlRepository>,
    app: &Router,
    verifier_user: &User,
) -> Initiation {
    let token = issue_request_token(state, verifier_user).await;
    let initiation = post_verifier_request(app, &token).await;
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let initiation_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let initiation = Initiation {
        request_uri: initiation_json["request_uri"].as_str().unwrap().to_string(),
        client_id: initiation_json["client_id"].as_str().unwrap().to_string(),
        state: initiation_json["state"].as_str().unwrap().to_string(),
    };
    // The initiation response carries the exact wallet-facing `client_id`
    // from configuration; the wallet launch must use that value verbatim.
    assert_eq!(
        initiation.client_id, CLIENT_ID,
        "initiation client_id must match configuration"
    );
    assert!(
        initiation.request_uri.starts_with(REQUEST_URI_BASE),
        "request_uri keeps its qid path"
    );
    initiation
}

/// Posts an empty-body request to the verifier request endpoint with `token`
/// as the bearer credential.
pub async fn post_verifier_request(app: &Router, token: &str) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Builds the wallet-facing `openid4vp://authorize` URL from an initiation and
/// asserts it carries the configured outer `client_id`. Returns the URL and its
/// query pairs so callers can check the by-reference `request_uri`.
pub fn wallet_authorize_url(
    client_id: &str,
    request_uri: &str,
) -> (url::Url, HashMap<String, String>) {
    let mut auth_url: url::Url = "openid4vp://authorize".parse().unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", request_uri)
        .finish();
    let pairs: HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some(CLIENT_ID),
        "outer client_id must match verifier"
    );
    (auth_url, pairs)
}

/// Reads the verifier result as the initiating requester and asserts that qid
/// parked exactly the verified `email` claim, with no other claims or holder
/// identifiers in the response.
pub async fn assert_verified_email_result(
    state: &SharedState<SqlRepository>,
    app: &Router,
    verifier_user: &User,
    state_token: &str,
) {
    let result_token = issue_request_token(state, verifier_user).await;
    let result_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/vc/v1/verifier/result/{state_token}"))
                .header("authorization", format!("Bearer {result_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(result_response.status(), StatusCode::OK);
    let result_body = result_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let result_json: serde_json::Value = serde_json::from_slice(&result_body).unwrap();
    let verified = result_json["verified_claims"].as_object().unwrap();
    assert_eq!(
        verified.get("email").and_then(|v| v.as_str()),
        Some("holder@example.com")
    );
    assert!(
        !verified.contains_key("name"),
        "only requested claims are returned"
    );
    assert!(
        !verified.contains_key("sub"),
        "only requested claims are returned"
    );
    let result_text = serde_json::to_string(&result_json).unwrap();
    assert!(!result_text.contains("Holder User"));
    assert!(!result_text.contains("wallet-holder"));
}
