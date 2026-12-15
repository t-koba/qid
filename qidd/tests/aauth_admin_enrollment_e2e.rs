//! Sequence 838 acceptance: the admin HTTP enrollment workflow drives AAuth
//! verification end to end, starting from an empty store with no direct
//! storage calls for enrollment or revocation.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use qid_core::{
    config::{
        AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig, DEFAULT_MAX_DCR_REQUEST_BYTES,
        DeploymentProfile, ObservabilityConfig, OpsConfig, PepRegistrationsConfig, PolicyConfig,
        ProtocolConfig, QidConfig, RealmConfig, ServerConfig, ServerPaths, SessionConfig,
        StorageConfig,
    },
    models::{Admin, AdminElevation, Session, User},
    state::SharedState,
    tenant::{RealmId, TenantId},
};
use qid_crypto::LocalSigner;
use qid_oidc::aauth::{AauthSignedRequest, verify_agent_request};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

const ISSUER: &str = "https://ps.example.com";
const AGENT: &str = "aauth:alice@example.com";

async fn setup() -> (
    axum::Router,
    Arc<SharedState<SqlRepository>>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("e2e.db");
    let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    repo.migrate().await.unwrap();
    let repo = Arc::new(repo);
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let config = QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: ServerConfig {
            listen: "0.0.0.0:8080".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            http_message_signatures: Default::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            notification: None,
            quic: Default::default(),
            max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
            dcr_registration_access_token_ttl_seconds:
                qid_core::config::DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        },
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig::default(),
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),
            id: "test".to_string(),
            issuer: "https://id.example.com".to_string(),
            display_name: Some("Test Realm".to_string()),
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: SessionConfig::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig::default(),
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    };
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    let now = qid_core::util::now_seconds();
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-e2e"),
            &RealmId::from("r"),
            "https://r.example.org",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-e2e"),
            &RealmId::from("admin-origin"),
            "https://id.example.com/admin-origin",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "owner".into(),
            realm_id: "r".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "security-admin@example.com".into(),
            realm_id: "admin-origin".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    state
        .repo
        .create_session(&Session {
            id: "source-admin".into(),
            realm_id: "admin-origin".into(),
            user_id: "security-admin@example.com".into(),
            auth_time: now,
            acr: Some("phr".into()),
            amr: vec!["webauthn".into()],
            idle_expires_at: now + 600,
            absolute_expires_at: now + 600,
            revoked: false,
            created_at: now,
            cnf: None,
        })
        .await
        .unwrap();
    state
        .repo
        .upsert_admin(&Admin {
            id: "admin-security".into(),
            tenant_id: "tenant-e2e".into(),
            subject: "security-admin@example.com".into(),
            roles: vec!["security.admin".into()],
            created_at: now,
        })
        .await
        .unwrap();
    state
        .repo
        .store_admin_elevation(&AdminElevation {
            id: "security-admin-session".into(),
            tenant_id: "tenant-e2e".into(),
            admin_id: "admin-security".into(),
            source_session_id: Some("source-admin".into()),
            acr: Some("phr".into()),
            amr: vec!["webauthn".into()],
            elevation_expires_at: now + 120,
            created_at: now,
        })
        .await
        .unwrap();
    let app = qid_admin::admin_routes(&state.paths).with_state(state.clone());
    (app, state, dir)
}

fn admin_post(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "seq838")
        .header("x-qid-admin-session-id", "security-admin-session")
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// --- Minimal RFC 9421 signing helpers (mirrors qid-oidc test support) ---

fn hwk(public_jwk: &serde_json::Value) -> String {
    use base64::Engine as _;
    format!(
        "hwk={}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(public_jwk).unwrap())
    )
}

fn signature_input(label: &str, components: &[&str], created: u64, alg: &str) -> String {
    format!(
        "{label}=({});created={created};alg=\"{alg}\"",
        components
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

fn signature_value(label: &str, raw: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "{label}=:{}:",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

fn signature_base(
    method: &str,
    authority: &str,
    path: &str,
    key: &str,
    params_text: &str,
    order: &[&str],
) -> Vec<u8> {
    let mut lines = Vec::new();
    for component in order {
        let value = match *component {
            "@method" => method.to_ascii_uppercase(),
            "@authority" => authority.to_ascii_lowercase(),
            "@path" => path.to_owned(),
            "signature-key" => key.to_owned(),
            _ => unreachable!("test covered set"),
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    lines.push(format!("\"@signature-params\": {params_text}"));
    lines.join("\n").into_bytes()
}

fn ec_sign(private_pem: &str, message: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    let signing = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).expect("ec test key");
    let signature: p256::ecdsa::Signature = signing.sign(message);
    signature.to_bytes().to_vec()
}

fn signed_get(
    authority: &str,
    path: &str,
    public_jwk: &serde_json::Value,
    private_pem: &str,
    created: u64,
) -> AauthSignedRequest {
    let components = ["@method", "@authority", "@path", "signature-key"];
    let key = hwk(public_jwk);
    let input = signature_input("sig1", &components, created, "ES256");
    let params_text = input[input.find('(').unwrap()..].to_owned();
    let base = signature_base("GET", authority, path, &key, &params_text, &components);
    AauthSignedRequest {
        method: "GET".to_owned(),
        authority: authority.to_ascii_lowercase(),
        path: path.to_owned(),
        signature_key: key,
        signature_input: input,
        signature: signature_value("sig1", &ec_sign(private_pem, &base)),
        content_digest: None,
    }
}

#[tokio::test]
async fn admin_enrollment_workflow_gates_aauth_verification() {
    let (app, state, _dir) = setup().await;

    // Fresh key pair; the public half travels over the admin API.
    let generated = qid_crypto::jwk::generate_es256("e2e").unwrap();
    let public_jwk = serde_json::to_value(&generated.public_jwk).unwrap();

    // 1. Enroll through the admin HTTP workflow (no direct storage calls).
    let enroll = app
        .clone()
        .oneshot(admin_post(
            "/admin/api/v1/r/aauth/enrollments",
            serde_json::json!({
                "issuer": ISSUER,
                "agent_id": AGENT,
                "user_id": "owner",
                "public_jwk": public_jwk,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(enroll.status(), StatusCode::CREATED);
    let view = response_json(enroll).await;
    assert_eq!(view["agent_id"], AGENT);
    assert_eq!(view["revoked"], false);
    // Verify at the server-assigned creation second: the enrollment is usable
    // in `[created_at, expires_at)`, while a client-captured pre-enroll `now`
    // can be stale by one second when the wall clock ticks between capture
    // and the admin handler's `audit.created_at` (correctly failing closed as
    // `InvalidKey` via `is_usable_at`).
    let now = view["created_at"]
        .as_u64()
        .expect("enroll view carries created_at");

    // 2. A signed agent request verifies while the enrollment is usable.
    let realm = RealmId::from("r");
    let request = signed_get(
        "ps.example.com",
        "/resource",
        &public_jwk,
        &generated.private_pem,
        now,
    );
    let verified = verify_agent_request(&*state.repo, &realm, ISSUER, &request, now)
        .await
        .expect("enrolled agent verifies");
    assert_eq!(verified.agent_id, AGENT);

    // 3. Revoke through the admin HTTP workflow.
    let revoke = app
        .clone()
        .oneshot(admin_post(
            &format!("/admin/api/v1/r/aauth/enrollments/{AGENT}/revoke"),
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

    // 4. The same-style request with a fresh signature fails closed.
    let fresh = signed_get(
        "ps.example.com",
        "/resource",
        &public_jwk,
        &generated.private_pem,
        now + 1,
    );
    assert_eq!(
        verify_agent_request(&*state.repo, &realm, ISSUER, &fresh, now + 1).await,
        Err(qid_oidc::aauth::AauthVerifyError::InvalidKey),
        "revoked enrollment must fail closed, not replay"
    );
}
