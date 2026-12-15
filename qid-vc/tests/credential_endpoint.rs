#![cfg(test)]

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{Method, Request, StatusCode},
    routing::get,
};
use http_body_util::BodyExt;
use qid_core::{
    cache::{MemoryCache, SharedCache},
    error::QidResult,
    models::User,
    state::SharedState,
    test_helpers, util,
};
use qid_crypto::{LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tempfile::TempDir;
use tokio::sync::OnceCell;
use tower::ServiceExt;

async fn test_jwks(
    State(state): State<Arc<SharedState<SqlRepository>>>,
) -> Json<serde_json::Value> {
    Json(state.jwks.clone())
}

struct TestDb {
    repo: SqlRepository,
    dir: TempDir,
}

impl TestDb {
    async fn new() -> Self {
        // Retain only bytes, not a pool or path tied to the first test's runtime.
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
                for suffix in ["-wal", "-shm", "-journal"] {
                    let mut sidecar = path.as_os_str().to_os_string();
                    sidecar.push(suffix);
                    assert!(
                        !std::path::Path::new(&sidecar).try_exists().unwrap(),
                        "closed SQLite schema template retained sidecar {suffix}"
                    );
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

    async fn close(self) {
        // Clones in router state share this pool; close it after all requests/tasks.
        self.repo.close().await;
        self.dir.close().unwrap();
    }
}

struct CountingCache {
    inner: MemoryCache,
    allocations: AtomicUsize,
}

impl CountingCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
            allocations: AtomicUsize::new(0),
        }
    }

    fn allocations(&self) -> usize {
        self.allocations.load(Ordering::SeqCst)
    }
}

impl SharedCache for CountingCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.allocations.fetch_add(1, Ordering::SeqCst);
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }
}

fn vc_keyring(realm: &str, name: &str) -> qid_core::config::KeyringConfig {
    qid_core::config::KeyringConfig {
        name: name.into(),
        realm_id: Some(realm.into()),
        purposes: vec!["other:vc_issuer".into()],
        signer: Default::default(),
        rotation: Default::default(),
    }
}

const CREDENTIAL_AUDIENCE: &str = "api://qid/vc";
const STATUS_AUDIENCE: &str = "api://qid/vc-status";

fn vc_audiences() -> Vec<String> {
    vec![CREDENTIAL_AUDIENCE.into(), STATUS_AUDIENCE.into()]
}

fn vc_config() -> qid_core::config::QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.vc.issuer_key_ref = Some("vc-test".into());
    config.crypto.keyrings = vec![
        qid_core::config::KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        vc_keyring("test", "vc-test"),
    ];
    config.realms[0].protocols.vc.credential_audience = Some(CREDENTIAL_AUDIENCE.into());
    config.realms[0].protocols.vc.status_audience = Some(STATUS_AUDIENCE.into());
    config
}

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>, User, TestDb) {
    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    let user = User {
        id: "vc-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("vc@example.com".to_string()),
        email_verified: true,
        display_name: Some("VC User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = vc_config();
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.vc_issuer_signers.insert(
        "test".into(),
        Arc::new(LocalSigner::from_secret("vc-test", b"dedicated-vc-secret")),
    );
    let state = Arc::new(state);
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    (app, state, user, db)
}

async fn issue_identity_access_token(state: &SharedState<SqlRepository>, user: &User) -> String {
    issue_access_token_with_scopes(
        state,
        user,
        &["openid".to_string(), "qid_identity".to_string()],
    )
    .await
}

async fn issue_access_token_with_scopes(
    state: &SharedState<SqlRepository>,
    user: &User,
    scopes: &[String],
) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        "vc-client",
        "test",
        scopes,
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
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

fn credential_proof(private_pem: &str, public_jwk: &qid_crypto::Jwk, nonce: &str) -> String {
    credential_proof_for_issuer(private_pem, public_jwk, nonce, "https://id.example.com")
}

fn credential_proof_for_issuer(
    private_pem: &str,
    public_jwk: &qid_crypto::Jwk,
    nonce: &str,
    issuer: &str,
) -> String {
    let binding = qid_vc::holder_binding_from_jwk(public_jwk).unwrap();
    sign_es256_jwt_with_jwk_header(
        private_pem.as_bytes(),
        public_jwk,
        "openid4vci-proof+jwt",
        &serde_json::json!({
            "iss": binding.jwk_thumbprint,
            "aud": issuer,
            "nonce": nonce,
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
            "cnf": { "jkt": binding.jwk_thumbprint }
        }),
    )
    .unwrap()
}

#[tokio::test]
async fn credential_endpoint_issues_sd_jwt_for_authorized_scope() {
    let (app, state, user, db) = setup().await;
    let holder_key = generate_es256("holder").unwrap();
    let holder_thumbprint = qid_vc::holder_binding_from_jwk(&holder_key.public_jwk)
        .unwrap()
        .jwk_thumbprint;
    let nonce = "credential-nonce-1";
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let (access_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["openid".to_string(), "qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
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

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub", "email", "name"],
                "selectively_disclosed_claims": ["email"],
                "lifetime_seconds": 900,
                "holder_jwk": holder_key.public_jwk,
                "proof": { "jwt": proof },
                "nonce": nonce
            })
            .to_string(),
        ))
        .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    let credential_jwt = body["credential"].as_str().unwrap().to_string();
    let token_data = state.vc_issuer_signers["test"]
        .decode_signature_only(&credential_jwt)
        .unwrap();
    let vc = token_data.claims.extra.get("vc").unwrap();

    let credential_id = vc["status"]["credential_id"].as_str().unwrap().to_string();
    assert_eq!(body["format"], "qid_sd_jwt_vc");
    assert_eq!(vc["issuer"], "https://id.example.com");
    assert_eq!(vc["subject"], "vc-user");
    assert_eq!(vc["visible_claims"]["sub"], "vc-user");
    assert_eq!(vc["visible_claims"]["name"], "VC User");
    assert!(vc["visible_claims"]["email"].is_null());
    assert_eq!(vc["disclosures"][0]["claim_name"], "email");
    assert_eq!(vc["holder_binding"]["jwk_thumbprint"], holder_thumbprint);
    assert_eq!(
        vc["status"]["status_list_uri"],
        format!("https://id.example.com/vc/v1/status/{credential_id}")
    );

    let status_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/status/{credential_id}"))
        .body(Body::empty())
        .unwrap();
    let status_response = app.clone().oneshot(status_request).await.unwrap();
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_bytes = status_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let status_body: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_body["credential_id"], credential_id);
    assert_eq!(status_body["revoked"], false);
    assert!(status_body["expires_at"].as_u64().is_some());
    // The public lookup carries no subject identity or revocation details.
    assert!(status_body.get("subject").is_none());
    assert!(status_body.get("revocation_reason").is_none());
    assert!(status_body.get("revoked_at").is_none());

    let issued_at = vc["issued_at"].as_u64().unwrap();
    let proof = sign_es256_jwt_with_jwk_header(
        holder_key.private_pem.as_bytes(),
        &holder_key.public_jwk,
        "openid4vp-proof+jwt",
        &serde_json::json!({
            "iss": holder_thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-1",
            "iat": issued_at,
            "jti": "proof-1",
            "credential_id": credential_id,
            "cnf": { "jkt": holder_thumbprint }
        }),
    )
    .unwrap();
    let email_salt = body["disclosures"][0]["salt"].as_str().unwrap();
    let verify_body = serde_json::json!({
        "credential": body["credential"].clone(),
        "disclosed_claims": {
            "email": { "value": "vc@example.com", "salt": email_salt }
        },
        "required_claims": ["sub", "email"],
        "now_epoch_seconds": issued_at,
        "presentation_proof": { "jwt": proof },
        "expected_audience": "https://verifier.example",
        "nonce": "nonce-1"
    });
    let verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    let verify_response = app.clone().oneshot(verify_request).await.unwrap();
    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_bytes = verify_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let verify_result: serde_json::Value = serde_json::from_slice(&verify_bytes).unwrap();
    assert_eq!(verify_result["credential_id"], credential_id);
    assert_eq!(verify_result["verified_claims"]["email"], "vc@example.com");

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{credential_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "account_closed" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let revoke_bytes = revoke_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let revoke_body: serde_json::Value = serde_json::from_slice(&revoke_bytes).unwrap();
    assert_eq!(revoke_body["credential_id"], credential_id);
    assert_eq!(revoke_body["revoked"], true);
    assert_eq!(revoke_body["revocation_reason"], "account_closed");

    let revoked_verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    let revoked_verify_response = app.clone().oneshot(revoked_verify_request).await.unwrap();
    assert_eq!(revoked_verify_response.status(), StatusCode::BAD_REQUEST);
    let revoked_verify_bytes = revoked_verify_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let revoked_verify_body: serde_json::Value =
        serde_json::from_slice(&revoked_verify_bytes).unwrap();
    assert_eq!(revoked_verify_body["error"], "invalid_request");
    db.close().await;
}

#[tokio::test]
async fn credential_revoke_requires_credential_owner() {
    let (app, state, user, db) = setup().await;
    let owner_token = issue_identity_access_token(&state, &user).await;
    let holder_key = generate_es256("revoke-owner-holder").unwrap();
    let nonce = "credential-revoke-nonce";
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {owner_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub"],
                "selectively_disclosed_claims": [],
                "lifetime_seconds": 900,
                "holder_jwk": holder_key.public_jwk,
                "proof": { "jwt": proof },
                "nonce": nonce
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let credential_jwt = body["credential"].as_str().unwrap();
    let token_data = state.vc_issuer_signers["test"]
        .decode_signature_only(credential_jwt)
        .unwrap();
    let credential_id = token_data.claims.extra["vc"]["status"]["credential_id"]
        .as_str()
        .unwrap()
        .to_string();

    let other = User {
        id: "other-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&other).await.unwrap();
    let other_token = issue_identity_access_token(&state, &other).await;

    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vc/v1/status/{credential_id}/revoke"))
                .header("authorization", format!("Bearer {other_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"owner_request"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::UNAUTHORIZED);
    let status = state
        .repo
        .get_vc_credential_status(&credential_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!status.revoked);

    let revoke_response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vc/v1/status/{credential_id}/revoke"))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"owner_request"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    db.close().await;
}

#[tokio::test]
async fn credential_endpoint_rejects_missing_scope() {
    let (app, state, user, db) = setup().await;
    let (access_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["openid".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: None,
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_token");
    db.close().await;
}

#[tokio::test]
async fn credential_issuer_metadata_advertises_supported_configuration() {
    let (app, _, _, db) = setup().await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(body["credential_issuer"], "https://id.example.com");
    assert_eq!(
        body["credential_configurations_supported"]["qid_identity_sd_jwt"]["scope"],
        "openid qid_identity"
    );
    assert_eq!(
        body["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc"
    );
    db.close().await;
}

#[tokio::test]
async fn credential_second_issuance_revokes_independently() {
    async fn issue_credential(
        app: Router,
        access_token: &str,
        holder: &qid_crypto::jwk::GeneratedKeyPair,
        nonce: &str,
        lifetime_seconds: u64,
    ) -> (String, String) {
        let proof = credential_proof(&holder.private_pem, &holder.public_jwk, nonce);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": "qid_identity_sd_jwt",
                    "claims": ["sub", "email", "name"],
                    "selectively_disclosed_claims": ["email"],
                    "lifetime_seconds": lifetime_seconds,
                    "holder_jwk": holder.public_jwk,
                    "proof": { "jwt": proof },
                    "nonce": nonce
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (
            body["credential"].as_str().unwrap().to_string(),
            body["disclosures"][0]["salt"].as_str().unwrap().to_string(),
        )
    }

    fn credential_id_of(state: &Arc<SharedState<SqlRepository>>, credential_jwt: &str) -> String {
        let token_data = state.vc_issuer_signers["test"]
            .decode_signature_only(credential_jwt)
            .unwrap();
        token_data.claims.extra.get("vc").unwrap()["status"]["credential_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let first_holder = generate_es256("holder-first").unwrap();
    let second_holder = generate_es256("holder-second").unwrap();
    let (first_jwt, _) = issue_credential(
        app.clone(),
        &access_token,
        &first_holder,
        "nonce-first",
        900,
    )
    .await;
    let (second_jwt, second_salt) = issue_credential(
        app.clone(),
        &access_token,
        &second_holder,
        "nonce-second",
        3600,
    )
    .await;
    let first_id = credential_id_of(&state, &first_jwt);
    let second_id = credential_id_of(&state, &second_jwt);
    assert_ne!(
        first_id, second_id,
        "separate issuances must not share an identifier"
    );

    // Revoking the first credential leaves the second verifiable.
    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{first_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "key_compromised" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let thumbprint = qid_vc::holder_binding_from_jwk(&second_holder.public_jwk)
        .unwrap()
        .jwk_thumbprint;
    let proof = sign_es256_jwt_with_jwk_header(
        second_holder.private_pem.as_bytes(),
        &second_holder.public_jwk,
        "openid4vp-proof+jwt",
        &serde_json::json!({
            "iss": thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-verify",
            "iat": util::now_seconds(),
            "jti": "proof-second",
            "credential_id": second_id,
            "cnf": { "jkt": thumbprint }
        }),
    )
    .unwrap();
    let verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential": second_jwt,
                "disclosed_claims": { "email": { "value": "vc@example.com", "salt": second_salt } },
                "required_claims": ["sub", "email"],
                "presentation_proof": { "jwt": proof },
                "expected_audience": "https://verifier.example",
                "nonce": "nonce-verify"
            })
            .to_string(),
        ))
        .unwrap();
    let verify_response = app.clone().oneshot(verify_request).await.unwrap();
    assert_eq!(verify_response.status(), StatusCode::OK);
    db.close().await;
}

#[tokio::test]
async fn credential_issuance_rejects_overflowing_lifetime() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let holder = generate_es256("holder-overflow").unwrap();
    let proof = credential_proof(&holder.private_pem, &holder.public_jwk, "nonce-overflow");
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub"],
                "lifetime_seconds": u64::MAX,
                "holder_jwk": holder.public_jwk,
                "proof": { "jwt": proof },
                "nonce": "nonce-overflow"
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn credential_issuance_enforces_configured_lifetime_ceiling() {
    // The default ceiling (86400) is representable, so only the policy
    // ceiling can reject 86401; the boundary value itself must succeed.
    async fn issue_with_lifetime(
        app: Router,
        access_token: &str,
        holder_private_pem: &str,
        holder_jwk: &qid_crypto::Jwk,
        nonce: &str,
        lifetime_seconds: u64,
    ) -> StatusCode {
        let proof = credential_proof(holder_private_pem, holder_jwk, nonce);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": "qid_identity_sd_jwt",
                    "claims": ["sub"],
                    "lifetime_seconds": lifetime_seconds,
                    "holder_jwk": holder_jwk,
                    "proof": { "jwt": proof },
                    "nonce": nonce
                })
                .to_string(),
            ))
            .unwrap();
        app.oneshot(request).await.unwrap().status()
    }

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let holder = generate_es256("holder-ceiling").unwrap();
    for (nonce, lifetime, expected) in [
        ("nonce-ceiling-ok", 86400, StatusCode::OK),
        ("nonce-ceiling-over", 86401, StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            issue_with_lifetime(
                app.clone(),
                &access_token,
                &holder.private_pem,
                &holder.public_jwk,
                nonce,
                lifetime,
            )
            .await,
            expected,
            "lifetime {lifetime} must map to {expected:?}"
        );
    }
    db.close().await;
}

#[tokio::test]
async fn credential_concurrent_issuances_use_distinct_revocable_identifiers() {
    use std::collections::HashSet;

    const PARALLEL_ISSUANCES: usize = 8;

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;

    // Same subject issued back-to-back (same second) with distinct holders and
    // alternating lifetimes, so a time/claim-derived identifier would collide.
    let mut handles = Vec::with_capacity(PARALLEL_ISSUANCES);
    for index in 0..PARALLEL_ISSUANCES {
        let app = app.clone();
        let access_token = access_token.clone();
        let holder = generate_es256(format!("holder-concurrent-{index}")).unwrap();
        let lifetime_seconds = if index % 2 == 0 { 900 } else { 3600 };
        let nonce = format!("nonce-concurrent-{index}");
        handles.push(tokio::spawn(async move {
            let proof = credential_proof(&holder.private_pem, &holder.public_jwk, &nonce);
            let request = Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/credential")
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "credential_configuration_id": "qid_identity_sd_jwt",
                        "claims": ["sub", "email"],
                        "selectively_disclosed_claims": [],
                        "lifetime_seconds": lifetime_seconds,
                        "holder_jwk": holder.public_jwk,
                        "proof": { "jwt": proof },
                        "nonce": nonce
                    })
                    .to_string(),
                ))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            body["credential"].as_str().unwrap().to_string()
        }));
    }

    let mut credential_jwts = Vec::with_capacity(PARALLEL_ISSUANCES);
    for handle in handles {
        credential_jwts.push(handle.await.unwrap());
    }

    let mut credential_ids = Vec::with_capacity(PARALLEL_ISSUANCES);
    for credential_jwt in &credential_jwts {
        let token_data = state.vc_issuer_signers["test"]
            .decode_signature_only(credential_jwt)
            .unwrap();
        credential_ids.push(
            token_data.claims.extra["vc"]["status"]["credential_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(
        credential_ids.iter().collect::<HashSet<_>>().len(),
        PARALLEL_ISSUANCES,
        "concurrent issuances must not share an identifier"
    );
    for credential_id in &credential_ids {
        let stored = state
            .repo
            .get_vc_credential_status(credential_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.revoked);
    }
    db.close().await;
}

#[tokio::test]
async fn realm_issuers_isolate_credentials_keys_status_and_metadata() {
    let (app, state, first_user, db) = setup().await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().unwrap();
    state.config.realms[0].issuer = "https://id.example.com/realms/test".into();
    let mut second_realm = state.config.realms[0].clone();
    second_realm.id = "second".into();
    second_realm.issuer = "https://id.example.com/realms/second/".into();
    second_realm.protocols.vc.issuer_key_ref = Some("second-vc".into());
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"second".into(),
            &second_realm.issuer,
            None,
        )
        .await
        .unwrap();
    state.config.realms.push(second_realm);
    state
        .config
        .crypto
        .keyrings
        .push(vc_keyring("second", "second-vc"));
    state.vc_issuer_signers.insert(
        "second".into(),
        Arc::new(LocalSigner::from_secret("second-vc", b"another-vc-secret")),
    );
    state.plan = qid_core::plan::RuntimePlan::from_config(&state.config).unwrap();
    let mut second_user = first_user.clone();
    second_user.id = "second-user".into();
    second_user.realm_id = "second".into();
    state.repo.create_user(&second_user).await.unwrap();
    let state = Arc::new(state);
    let holder = generate_es256("holder").unwrap();
    let binding = qid_vc::holder_binding_from_jwk(&holder.public_jwk).unwrap();

    for user in [&first_user, &second_user] {
        let realm = state.plan.realm(&user.realm_id).unwrap();
        let id_token = qid_oauth::endpoints::issue_id_token(
            &state,
            &realm.issuer,
            user,
            "vc-client",
            &realm.id,
            &["openid".into()],
            TokenIssueClaims::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            state
                .signer
                .decode_signature_only(&id_token)
                .unwrap()
                .claims
                .iss
                .as_deref(),
            Some(realm.issuer.as_str())
        );
        for signer in state.vc_issuer_signers.values() {
            assert!(signer.decode_signature_only(&id_token).is_err());
        }
        let (access_token, _) = issue_access_token(
            &state,
            &realm.issuer,
            user,
            "vc-client",
            &realm.id,
            &["openid".into(), "qid_identity".into()],
            TokenIssueClaims {
                audience: Some(&vc_audiences()),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {access_token}").parse().unwrap(),
        );
        let nonce = "realm-nonce";
        let make_request = |audience: &str| {
            serde_json::from_value(serde_json::json!({
            "claims": ["sub"], "holder_jwk": holder.public_jwk,
            "proof": { "jwt": credential_proof_for_issuer(&holder.private_pem, &holder.public_jwk, nonce, audience) },
            "nonce": nonce,
        })).unwrap()
        };
        // The shared deployment endpoint is not the issuing realm's proof audience.
        assert!(
            qid_vc::issue_credential_from_bearer(
                &state,
                &headers,
                make_request(&state.plan.public_base_url)
            )
            .await
            .is_err()
        );
        let issued =
            qid_vc::issue_credential_from_bearer(&state, &headers, make_request(&realm.issuer))
                .await
                .unwrap();
        let signer = &state.vc_issuer_signers[&realm.id];
        let token = signer.decode_signature_only(&issued.credential).unwrap();
        assert_eq!(token.claims.iss.as_deref(), Some(realm.issuer.as_str()));
        assert_eq!(token.claims.extra["vc"]["issuer"], realm.issuer);
        assert!(
            state
                .signer
                .decode_signature_only(&issued.credential)
                .is_err()
        );
        for (id, other_signer) in &state.vc_issuer_signers {
            if id != &realm.id {
                assert!(
                    other_signer
                        .decode_signature_only(&issued.credential)
                        .is_err()
                );
            }
        }
        let presentation_proof = sign_es256_jwt_with_jwk_header(
            holder.private_pem.as_bytes(),
            &holder.public_jwk,
            "openid4vp-proof+jwt",
            &serde_json::json!({
                "iss": binding.jwk_thumbprint, "aud": "https://verifier.example",
                "nonce": nonce, "iat": util::now_seconds(), "jti": "presentation",
                "credential_id": token.claims.extra["vc"]["status"]["credential_id"],
                "cnf": { "jkt": binding.jwk_thumbprint }
            }),
        )
        .unwrap();
        let request: qid_vc::PresentationVerificationRequest = serde_json::from_value(serde_json::json!({
            "credential": issued.credential, "presentation_proof": { "jwt": presentation_proof },
            "expected_audience": "https://verifier.example", "nonce": nonce
        })).unwrap();
        let verified = qid_vc::verify_presentation_with_status(&state, request.clone())
            .await
            .unwrap();
        assert_eq!(verified.issuer, realm.issuer);
        // Neither the primary signer nor another realm can assert this issuer.
        for (id, other_signer) in &state.vc_issuer_signers {
            if id == &realm.id {
                continue;
            }
            let mut forged = request.clone();
            forged.credential = other_signer.sign(&token.claims).unwrap();
            assert!(
                qid_vc::verify_presentation_with_status(&state, forged)
                    .await
                    .unwrap_err()
                    .message()
                    .contains("signature")
            );
        }
        let mut forged = request.clone();
        forged.credential = state.signer.sign(&token.claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .is_err()
        );
        let mut foreign_claims = token.claims.clone();
        foreign_claims.iss = Some("https://untrusted.example".into());
        let mut forged = request.clone();
        forged.credential = signer.sign(&foreign_claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .unwrap_err()
                .message()
                .contains("untrusted")
        );
        // A signature is not enough if the status record belongs to another realm.
        let mut wrong_status_credential: qid_vc::SdJwtCredential =
            serde_json::from_value(token.claims.extra["vc"].clone()).unwrap();
        wrong_status_credential.status.credential_id = ulid::Ulid::new().to_string();
        let status =
            qid_vc::issuer::credential_status_record("wrong-realm", &wrong_status_credential);
        state
            .repo
            .store_vc_credential_status(&status)
            .await
            .unwrap();
        let mut claims = token.claims.clone();
        claims.extra.insert(
            "vc".into(),
            serde_json::to_value(wrong_status_credential).unwrap(),
        );
        let mut forged = request.clone();
        forged.credential = signer.sign(&claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .unwrap_err()
                .message()
                .contains("another realm")
        );
    }
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    for (path, expected) in [
        ("/.well-known/openid-credential-issuer", None),
        ("/.well-known/openid-credential-issuer/", None),
        (
            "/.well-known/openid-credential-issuer/realms/test",
            Some("https://id.example.com/realms/test"),
        ),
        ("/.well-known/openid-credential-issuer/realms/second", None),
        (
            "/.well-known/openid-credential-issuer/realms/second/",
            Some("https://id.example.com/realms/second/"),
        ),
        ("/.well-known/openid-credential-issuer/realms/missing", None),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if expected.is_some() {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        if let Some(issuer) = expected {
            let body: serde_json::Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(body["credential_issuer"], issuer);
            assert_eq!(
                body["jwks_uri"],
                format!("https://id.example.com{}", state.paths.jwks)
            );
        }
    }
    db.close().await;
}

#[tokio::test]
async fn single_realm_metadata_path_matches_exact_issuer_identifier() {
    let (app, state, _, db) = setup().await;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-credential-issuer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["credential_issuer"], "https://id.example.com");
    assert_eq!(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/openid-credential-issuer/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    drop(app);

    let mut state = Arc::try_unwrap(state).ok().unwrap();
    state.config.realms[0].issuer = "https://id.example.com/credentials/corp//".into();
    state.config.realms[0].display_name = None;
    state.plan = qid_core::plan::RuntimePlan::from_config(&state.config).unwrap();
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(Arc::new(state));
    for (path, expected) in [
        ("/.well-known/openid-credential-issuer", false),
        ("/.well-known/openid-credential-issuer/", false),
        ("/.well-known/openid-credential-issuer/realms/test/", false),
        (
            "/.well-known/openid-credential-issuer/credentials/corp/",
            false,
        ),
        (
            "/.well-known/openid-credential-issuer/credentials/corp//",
            true,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status() == StatusCode::OK, expected, "{path}");
        if expected {
            let body: serde_json::Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(
                body["credential_issuer"],
                "https://id.example.com/credentials/corp//"
            );
            assert_eq!(body["display"][0]["name"], "test");
        }
    }
    db.close().await;
}

// Direct consumer coverage uses an immediate-flush File store so every refusal
// can assert that no credential or revocation was persisted, not just an error.
#[tokio::test]
async fn bearer_consumers_require_their_exact_configured_audience_without_mutation() {
    use qid_core::{
        error::QidError,
        models::{AccessToken, TokenFormat},
    };
    use qid_storage::FileRepository;

    let dir = std::env::temp_dir().join(format!("qid-vc-audience-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    let user = User {
        id: "vc-user".into(),
        realm_id: "test".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let mut state = SharedState::new(vc_config(), repo, signer, serde_json::json!({})).unwrap();
    state.vc_issuer_signers.insert(
        "test".into(),
        Arc::new(LocalSigner::from_secret("vc-test", b"dedicated-vc-secret")),
    );
    let mut state = Arc::new(state);
    let holder = generate_es256("audience-holder").unwrap();
    let nonce = "audience-nonce";
    let request: qid_vc::CredentialRequest = serde_json::from_value(serde_json::json!({
        "claims": ["sub"], "holder_jwk": holder.public_jwk,
        "proof": {"jwt": credential_proof(&holder.private_pem, &holder.public_jwk, nonce)},
        "nonce": nonce
    }))
    .unwrap();
    let revocation = qid_vc::CredentialRevocationRequest {
        reason: "owner_request".into(),
    };

    async fn headers(
        state: &SharedState<FileRepository>,
        audiences: &[&str],
        resources: &[&str],
    ) -> axum::http::HeaderMap {
        let jti = ulid::Ulid::new().to_string();
        // Explicit stored audiences also cover legacy empty sets, which normal
        // issuance replaces with a client audience. Generic decoding must not
        // authorize this consumer based on a resource or any other token field.
        let issued_at = util::now_seconds();
        let record = AccessToken {
            jti: jti.clone(),
            family_id: None,
            user_id: "vc-user".into(),
            client_id: "vc-client".into(),
            client_registration_id: None,
            realm_id: "test".into(),
            pairwise_subject: None,
            scopes: vec!["qid_identity".into()],
            audience: audiences.iter().copied().map(String::from).collect(),
            resource: resources.iter().copied().map(String::from).collect(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: vec![],
            nonce: None,
            sender_constraint: None,
            token_format: TokenFormat::Opaque,
            expires_at: issued_at + 300,
            revoked: false,
            issued_at,
        };
        state.repo.create_access_token(&record).await.unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!(
                "Bearer {}",
                qid_oauth::endpoints::encode_opaque_access_token(&jti)
            )
            .parse()
            .unwrap(),
        );
        headers
    }

    // A target in a multi-audience set suffices; status audience is not needed
    // to issue, and the issuance audience is not needed to revoke.
    let issuance_headers = headers(&state, &["api://unrelated", CREDENTIAL_AUDIENCE], &[]).await;
    let issued = qid_vc::issue_credential_from_bearer(&state, &issuance_headers, request.clone())
        .await
        .unwrap();
    let claims = state.vc_issuer_signers["test"]
        .decode_signature_only(&issued.credential)
        .unwrap();
    let credential_id = claims.claims.extra["vc"]["status"]["credential_id"]
        .as_str()
        .unwrap();
    let original = state
        .repo
        .get_vc_credential_status(credential_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!original.revoked);

    for issuance in [true, false] {
        let (target, other, resource) = if issuance {
            (
                CREDENTIAL_AUDIENCE,
                STATUS_AUDIENCE,
                "https://id.example.com/vc/v1",
            )
        } else {
            (
                STATUS_AUDIENCE,
                CREDENTIAL_AUDIENCE,
                "https://id.example.com/vc/v1/status",
            )
        };
        for (configured, audiences, resources) in [
            (None, vec![target], vec![]),
            (Some(""), vec![target], vec![]),
            (Some(" \t"), vec![" \t"], vec![]),
            (Some(target), vec![], vec![]),
            (Some(target), vec!["api://wrong"], vec![]),
            (Some(target), vec![other], vec![]),
            (Some(target), vec!["https://id.example.com"], vec![]),
            (Some(target), vec!["api://wrong"], vec![resource, target]),
            (
                Some(target),
                vec!["API://qid/vc", "API://qid/vc-status"],
                vec![],
            ),
        ] {
            let realm = &mut Arc::get_mut(&mut state).unwrap().plan.realms[0];
            if issuance {
                realm.vc_credential_audience = configured.map(str::to_string);
            } else {
                realm.vc_status_audience = configured.map(str::to_string);
            }
            let headers = headers(&state, &audiences, &resources).await;
            let before = std::fs::read(&path).unwrap();
            let error = if issuance {
                qid_vc::issue_credential_from_bearer(&state, &headers, request.clone())
                    .await
                    .unwrap_err()
            } else {
                qid_vc::revoke_credential_from_bearer(
                    &state,
                    &headers,
                    credential_id,
                    revocation.clone(),
                )
                .await
                .unwrap_err()
            };
            assert!(matches!(error, QidError::Unauthorized { .. }), "{error}");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "refusal must not persist a credential or change status"
            );
            assert_eq!(
                serde_json::to_value(
                    state
                        .repo
                        .get_vc_credential_status(credential_id)
                        .await
                        .unwrap()
                        .unwrap()
                )
                .unwrap(),
                serde_json::to_value(&original).unwrap()
            );
        }
    }
    Arc::get_mut(&mut state).unwrap().plan.realms[0].vc_status_audience =
        Some(STATUS_AUDIENCE.into());
    let status_headers = headers(&state, &["api://unrelated", STATUS_AUDIENCE], &[]).await;
    // The target audience must not disable the independent issuer check.
    let mut wrong_issuer = original.clone();
    wrong_issuer.credential_id = ulid::Ulid::new().to_string();
    wrong_issuer.issuer = "https://other-issuer.example.com".into();
    state
        .repo
        .store_vc_credential_status(&wrong_issuer)
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let error = qid_vc::revoke_credential_from_bearer(
        &state,
        &status_headers,
        &wrong_issuer.credential_id,
        revocation.clone(),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, QidError::Unauthorized { .. }));
    assert!(error.message().contains("issuer"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let revoked =
        qid_vc::revoke_credential_from_bearer(&state, &status_headers, credential_id, revocation)
            .await
            .unwrap();
    assert!(revoked.revoked);
    assert!(
        state
            .repo
            .get_vc_credential_status(credential_id)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    drop(state);
    std::fs::remove_dir_all(dir).unwrap();
}

fn public_jwk_json(public_jwk: &qid_crypto::Jwk) -> serde_json::Value {
    let mut value = serde_json::to_value(public_jwk).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .retain(|_, member| !member.is_null());
    value
}

fn stripped_public_jwk(public_jwk: &qid_crypto::Jwk) -> serde_json::Value {
    let mut value = public_jwk_json(public_jwk);
    let object = value.as_object_mut().unwrap();
    object.remove("kid");
    object.remove("alg");
    value
}

fn sign_standard_proof_with_header_jwk(
    private_pem: &str,
    header_jwk: serde_json::Value,
    extra_header: Option<serde_json::Value>,
    payload: &serde_json::Value,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut header_map = serde_json::Map::new();
    header_map.insert("alg".to_string(), serde_json::json!("ES256"));
    header_map.insert("typ".to_string(), serde_json::json!("openid4vci-proof+jwt"));
    header_map.insert("jwk".to_string(), header_jwk);
    if let Some(extra) = extra_header
        && let Some(extra_object) = extra.as_object()
    {
        for (key, value) in extra_object {
            header_map.insert(key.clone(), value.clone());
        }
    }
    let header = serde_json::Value::Object(header_map);
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::DecodePrivateKey;
    let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(private_pem).unwrap();
    let signature: p256::ecdsa::Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

async fn fetch_c_nonce(app: &Router, nonce_uri: &str) -> (String, u64) {
    let request = Request::builder()
        .method(Method::POST)
        .uri(nonce_uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "no-store",
        "nonce responses must not be cached"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let nonce = body["c_nonce"]
        .as_str()
        .expect("c_nonce must be a string")
        .to_string();
    let expires_in = body["c_nonce_expires_in"]
        .as_u64()
        .expect("c_nonce_expires_in must be a number");
    assert!(
        !nonce.is_empty(),
        "c_nonce must be unpredictable and non-empty"
    );
    (nonce, expires_in)
}

async fn sign_proof_with_fresh_nonce(
    app: &Router,
    private_pem: &str,
    header_jwk: serde_json::Value,
    extra_header: Option<serde_json::Value>,
    mut payload: serde_json::Value,
) -> String {
    let (nonce, _) = fetch_c_nonce(app, "/vc/v1/nonce").await;
    payload["nonce"] = serde_json::Value::String(nonce);
    sign_standard_proof_with_header_jwk(private_pem, header_jwk, extra_header, &payload)
}

async fn setup_es256_issuer_app() -> (Router, Arc<SharedState<SqlRepository>>, User, TestDb) {
    let (app, state, user, db) = setup().await;
    drop(app);
    let issuer_key = generate_es256("vc-test").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-test", issuer_key.private_pem.as_bytes()).unwrap());
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut
        .vc_issuer_signers
        .insert("test".into(), issuer_signer);
    state_mut.jwks = serde_json::json!({ "keys": [issuer_key.public_jwk] });
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());
    (app, state, user, db)
}

#[tokio::test]
async fn oid4vci_jwt_vc_json_wallet_issues_verifies_and_revokes() {
    let (app, state, user, db) = setup().await;
    drop(app);
    // The standard credential is publicly verifiable, so the realm issuer
    // must be asymmetric. Use a true ES256 issuer key and publish its public
    // JWK through the in-process JWKS backing the advertised `jwks_uri`.
    let issuer_key = generate_es256("vc-test").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-test", issuer_key.private_pem.as_bytes()).unwrap());
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut
        .vc_issuer_signers
        .insert("test".into(), issuer_signer);
    state_mut.plan.realms[0].vc_max_credential_lifetime_seconds = 1800;
    state_mut.jwks = serde_json::json!({ "keys": [issuer_key.public_jwk] });
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    // Wallet reads issuer metadata and selects the standard configuration.
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert_eq!(metadata["credential_issuer"], "https://id.example.com");
    let standard_id = "qid_identity_jwt_vc_json";
    let standard = &metadata["credential_configurations_supported"][standard_id];
    assert_eq!(standard["format"], "jwt_vc_json");
    let standard_scope = standard["scope"].as_str().expect("advertised scope");
    assert_eq!(standard_scope, "qid_identity");
    let types = standard["credential_definition"]["type"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(types.contains(&"VerifiableCredential"));
    assert!(types.contains(&"QidIdentityCredential"));
    let proof_algs = standard["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(proof_algs.contains(&"ES256"));
    // The advertised credential alg follows the realm's actual asymmetric
    // issuer signer: exactly the current alg, never a broader static list.
    let signing_algs = standard["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing_algs, vec!["ES256"]);
    assert_eq!(
        metadata["jwks_uri"],
        serde_json::json!(format!("https://id.example.com{}", state.paths.jwks))
    );
    assert_eq!(
        metadata["nonce_endpoint"],
        serde_json::json!("https://id.example.com/vc/v1/nonce"),
        "jwt_vc_json issuers must advertise a stable per-issuer nonce endpoint"
    );
    // The standard configuration uses format-appropriate names only.
    assert!(standard.get("claim_names").is_none());
    // The private configuration is still advertised unchanged.
    let private = &metadata["credential_configurations_supported"]["qid_identity_sd_jwt"];
    assert_eq!(private["format"], "qid_sd_jwt_vc");
    assert_eq!(private["scope"], "openid qid_identity");

    // Wallet builds a standard proof from the advertised issuer. The public
    // JWK omits the optional `kid` and `alg` members as in OID4VCI Appendix F.
    let holder = generate_es256("jwt-vc-json-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    assert!(stripped_jwk.get("kid").is_none());
    assert!(stripped_jwk.get("alg").is_none());
    let expected_thumbprint = qid_crypto::jwk::jwk_thumbprint(&holder.public_jwk).unwrap();
    let proof_payload = serde_json::json!({
        "iss": "vc-client",
        "aud": "https://id.example.com",
        "iat": util::now_seconds(),
        "jti": format!("proof-{}", ulid::Ulid::new()),
    });
    let proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        proof_payload,
    )
    .await;
    let access_token =
        issue_access_token_with_scopes(&state, &user, &[standard_scope.to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "no-store",
        "credential responses must not be cached"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Standard envelope only; the private envelope is untouched for qid_sd_jwt_vc.
    assert!(body.get("format").is_none());
    assert!(body.get("credential").is_none());
    assert!(body.get("disclosures").is_none());
    let credential_jwt = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(credential_jwt.split('.').count(), 3);
    assert_eq!(body["credentials"].as_array().unwrap().len(), 1);

    // Verifier fetches the advertised `jwks_uri` through the in-process
    // server, selects by credential header `kid`, and verifies with a public
    // key, never the issuer private signer.
    let jwks_path = url::Url::parse(metadata["jwks_uri"].as_str().unwrap())
        .unwrap()
        .path()
        .to_string();
    let jwks_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(jwks_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(jwks_response.status(), StatusCode::OK);
    let jwks_bytes = jwks_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let jwks: serde_json::Value = serde_json::from_slice(&jwks_bytes).unwrap();
    let jwks_keys = jwks
        .get("keys")
        .and_then(|keys| keys.as_array())
        .expect("issuer JWKS must expose keys");
    let credential_header_part = credential_jwt
        .split('.')
        .next()
        .expect("credential JWT must have a header");
    let credential_header: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(credential_header_part)
            .expect("credential header must decode");
    assert_eq!(credential_header["alg"].as_str(), Some("ES256"));
    let credential_kid = credential_header["kid"]
        .as_str()
        .expect("issuer JWT must carry kid");
    let issuer_jwk_value = jwks_keys
        .iter()
        .find(|key| key.get("kid").and_then(|kid| kid.as_str()) == Some(credential_kid))
        .expect("issuer kid must resolve in the advertised JWKS");
    let issuer_jwk: qid_crypto::Jwk =
        serde_json::from_value(issuer_jwk_value.clone()).expect("issuer JWK must decode");
    qid_crypto::jwt::verify_jwt_signature_with_jwk(&credential_jwt, &issuer_jwk, "ES256")
        .expect("issuer signature must verify against the JWKS");
    // Parse claims independently of the issuer private signer and assert the
    // W3C structure without qid's private model.
    let credential_payload_part = credential_jwt
        .split('.')
        .nth(1)
        .expect("credential JWT must have claims");
    let credential_payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(credential_payload_part)
            .expect("credential claims must decode");
    assert_eq!(credential_payload["iss"], "https://id.example.com");
    assert_eq!(
        credential_payload["sub"],
        credential_payload["vc"]["credentialSubject"]["id"]
    );
    let credential_uri = credential_payload["jti"].as_str().unwrap().to_string();
    assert!(credential_uri.starts_with("urn:qid:vc:"));
    let issued_at = credential_payload["nbf"].as_u64().unwrap();
    let expires_at = credential_payload["exp"].as_u64().unwrap();
    assert!(expires_at > issued_at);
    assert_eq!(
        expires_at - issued_at,
        1800,
        "a positive sub-hour realm maximum must still permit issuance"
    );
    let vc = &credential_payload["vc"];
    assert!(
        vc.get("visible_claims").is_none(),
        "jwt_vc_json must not carry the private SdJwtCredential schema"
    );
    assert_eq!(
        vc["@context"][0].as_str().unwrap(),
        "https://www.w3.org/2018/credentials/v1"
    );
    assert_eq!(
        vc["@context"][1]["QidIdentityCredential"],
        "https://id.example.com/credentials#QidIdentityCredential"
    );
    assert_eq!(vc["@context"][1]["email"], "https://schema.org/email");
    let vc_types = vc["type"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(vc_types.contains(&"VerifiableCredential"));
    assert!(vc_types.contains(&"QidIdentityCredential"));
    assert_eq!(vc["issuer"], "https://id.example.com");
    assert_eq!(vc["id"], credential_uri);
    assert!(vc["issuanceDate"].as_str().unwrap().ends_with('Z'));
    // W3C mapping: the subject identifier is an issuer-scoped absolute URI in
    // `credentialSubject.id`, matches JWT `sub`, and never emits private `sub`.
    assert_eq!(
        vc["credentialSubject"]["id"],
        format!(
            "https://id.example.com/subjects/{}",
            qid_core::util::base64_url_encode(user.id.as_bytes())
        )
    );
    assert!(vc["credentialSubject"].get("sub").is_none());
    assert_eq!(vc["credentialSubject"]["name"], "VC User");
    assert_eq!(
        credential_payload["cnf"]["jkt"].as_str().unwrap(),
        expected_thumbprint
    );
    // qid-specific status pointer stays resolvable; no interop is claimed for it.
    assert_eq!(vc["credentialStatus"]["type"], "QidCredentialStatusV1");
    let status_id = vc["credentialStatus"]["id"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    assert!(!status_id.is_empty());
    assert_ne!(status_id, credential_uri);
    assert_eq!(
        vc["credentialStatus"]["id"],
        format!("https://id.example.com/vc/v1/status/{status_id}")
    );

    // Compatible wallets that still send `kid` and `alg` keep working when the
    // JWK `alg` matches the proof `alg`.
    let compat_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        public_jwk_json(&holder.public_jwk),
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let compat_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [compat_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let compat_response = app.clone().oneshot(compat_request).await.unwrap();
    assert_eq!(compat_response.status(), StatusCode::OK);

    // A present null `iss` is malformed, not equivalent to an absent optional claim.
    let null_issuer_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        serde_json::json!({
            "iss": null,
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let null_issuer_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [null_issuer_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let null_issuer_response = app.clone().oneshot(null_issuer_request).await.unwrap();
    assert_eq!(null_issuer_response.status(), StatusCode::BAD_REQUEST);

    // Optional JWT time bounds remain enforced even though proof verification
    // uses the shared signature-only primitive.
    let proof_now = util::now_seconds();
    for time_claims in [
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": proof_now,
            "exp": proof_now.saturating_sub(120),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": proof_now,
            "nbf": proof_now.saturating_add(120),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    ] {
        let mut timed_claims = time_claims.clone();
        let (timed_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
        timed_claims["nonce"] = serde_json::Value::String(timed_nonce);
        let invalid_time_proof = sign_standard_proof_with_header_jwk(
            &holder.private_pem,
            stripped_jwk.clone(),
            None,
            &timed_claims,
        );
        let invalid_time_request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": standard_id,
                    "proofs": { "jwt": [invalid_time_proof] }
                })
                .to_string(),
            ))
            .unwrap();
        let invalid_time_response = app.clone().oneshot(invalid_time_request).await.unwrap();
        assert_eq!(invalid_time_response.status(), StatusCode::BAD_REQUEST);
    }

    // Unimplemented standard request fields fail closed; notably, an
    // encryption request must never be silently served as a plaintext VC.
    let extension_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    for (name, value) in [
        ("format", serde_json::json!("jwt_vc_json")),
        ("nonce", serde_json::json!("")),
        ("lifetime_seconds", serde_json::json!(300)),
        (
            "status_list_uri",
            serde_json::json!("https://attacker.example/status"),
        ),
        (
            "credential_response_encryption",
            serde_json::json!({ "alg": "ECDH-ES", "enc": "A256GCM" }),
        ),
    ] {
        let mut body = serde_json::json!({
            "credential_configuration_id": standard_id,
            "proofs": { "jwt": [extension_proof] }
        });
        body.as_object_mut()
            .unwrap()
            .insert(name.to_string(), value);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
    }

    // Private JWK material in the proof header is rejected fail-closed.
    let mut private_jwk = stripped_jwk.clone();
    private_jwk["d"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let private_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        private_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let private_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [private_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let private_response = app.clone().oneshot(private_request).await.unwrap();
    assert_eq!(private_response.status(), StatusCode::BAD_REQUEST);
    let private_bytes = private_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let private_body: serde_json::Value = serde_json::from_slice(&private_bytes).unwrap();
    assert_eq!(private_body["error"], "invalid_request");

    // A public JWK extension outside the implemented profile is rejected.
    let mut extended_jwk = stripped_jwk.clone();
    extended_jwk["key_ops"] = serde_json::json!(["verify"]);
    let extended_jwk_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        extended_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let extended_jwk_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [extended_jwk_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let extended_jwk_response = app.clone().oneshot(extended_jwk_request).await.unwrap();
    assert_eq!(extended_jwk_response.status(), StatusCode::BAD_REQUEST);

    // Unsupported JOSE critical/encoding parameters are not silently ignored.
    let unsupported_header_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        Some(serde_json::json!({ "b64": false, "crit": ["b64"] })),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let unsupported_header_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [unsupported_header_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let unsupported_header_response = app
        .clone()
        .oneshot(unsupported_header_request)
        .await
        .unwrap();
    assert_eq!(
        unsupported_header_response.status(),
        StatusCode::BAD_REQUEST
    );

    // An empty `kid` alongside `jwk` still counts as a second key reference.
    let empty_kid_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        Some(serde_json::json!({ "kid": "" })),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let empty_kid_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [empty_kid_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let empty_kid_response = app.clone().oneshot(empty_kid_request).await.unwrap();
    assert_eq!(empty_kid_response.status(), StatusCode::BAD_REQUEST);

    // A JWK `alg` that disagrees with the proof `alg` is rejected.
    let mut mismatched_jwk = stripped_jwk.clone();
    mismatched_jwk["alg"] = serde_json::json!("EdDSA");
    let mismatched_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        mismatched_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let mismatched_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [mismatched_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let mismatched_response = app.clone().oneshot(mismatched_request).await.unwrap();
    assert_eq!(mismatched_response.status(), StatusCode::BAD_REQUEST);

    // The same qid status record backs revocation checks.
    let status_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/status/{status_id}"))
        .body(Body::empty())
        .unwrap();
    let status_response = app.clone().oneshot(status_request).await.unwrap();
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_bytes = status_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let status_body: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_body["credential_id"], status_id);
    assert_eq!(status_body["revoked"], false);

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{status_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "key_compromised" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let stored = state
        .repo
        .get_vc_credential_status(&status_id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.revoked);
    db.close().await;
}

#[tokio::test]
async fn oid4vci_jwt_vc_json_hidden_with_symmetric_issuer() {
    // The default test realm uses a symmetric (`HS256`) VC issuer signer:
    // the standard configuration must stay hidden and issuance must fail
    // closed, while the private configuration keeps working unchanged.
    let (app, state, user, db) = setup().await;
    assert_eq!(
        state.vc_issuer_signers["test"].algorithm(),
        "HS256",
        "this fixture must keep the symmetric issuer signer"
    );

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert!(
        metadata["credential_configurations_supported"]
            .get("qid_identity_jwt_vc_json")
            .is_none(),
        "symmetric issuer must not advertise jwt_vc_json"
    );
    assert_eq!(
        metadata["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc",
        "private configuration stays advertised"
    );

    // A standard request against the symmetric issuer fails closed even with
    // an otherwise valid holder proof (stripped JWK, Appendix F style).
    let holder = generate_es256("symmetric-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token = issue_identity_access_token(&state, &user).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_jwt_vc_json",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_request");
    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_budget_denial_precedes_cache_allocation() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_max_attempts = Some(1);
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(300);
    let cache = Arc::new(CountingCache::new());
    state = state.with_shared_cache(cache.clone());
    let state = Arc::new(state);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(cache.allocations(), 1);
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("test", &nonce))
            .is_some()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let denied = app.clone().oneshot(request).await.unwrap();
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = denied.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "too_many_requests");
    let description = body["error_description"].as_str().unwrap();
    assert!(description.contains("temporarily unavailable"));
    for internal in ["5000", "300", "budget", "RateLimiter", "realm"] {
        assert!(!description.contains(internal));
    }
    assert!(body.get("c_nonce").is_none());
    assert_eq!(cache.allocations(), 1);

    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_endpoint_issues_unpredictable_single_use_nonce() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;

    // Metadata advertises a stable per-issuer nonce endpoint only for jwt_vc_json issuers.
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert_eq!(
        metadata["nonce_endpoint"],
        serde_json::json!("https://id.example.com/vc/v1/nonce")
    );

    // The endpoint is unauthenticated and returns JSON with Cache-Control: no-store.
    let (first, expires_in) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(expires_in, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert!(expires_in > 0 && expires_in <= 600);
    let (second, second_expires) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(second_expires, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert_ne!(first, second, "c_nonce values must be unpredictable");
    assert!(first.len() >= 16 && second.len() >= 16);

    // Unknown nonce paths fail closed without issuing a nonce.
    let unknown = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce/unknown-realm-path")
        .body(Body::empty())
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // GET is not the nonce endpoint method.
    let get = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_ne!(get_response.status(), StatusCode::OK);

    // Keys are scoped to the issuing realm: the same nonce string under a
    // different realm id is a different cache entry.
    assert_ne!(
        qid_vc::oid4vci_nonce_key("test", &first),
        qid_vc::oid4vci_nonce_key("other", &first)
    );
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("other", &first))
            .is_none()
    );
    db.close().await;
}

#[tokio::test]
async fn oid4vci_jwt_vc_json_requires_fresh_single_use_nonce() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("replay-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let standard_id = "qid_identity_jwt_vc_json";

    async fn credential_with_proof(
        app: &Router,
        access_token: &str,
        standard_id: &str,
        proof: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": standard_id,
                    "proofs": { "jwt": [proof] }
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, body)
    }

    // Missing proof nonce fails closed before any credential is stored.
    let missing_nonce_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token = issue_identity_access_token(&state, &user).await;
    let (status, body) =
        credential_with_proof(&app, &token, standard_id, &missing_nonce_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Unknown (never-issued) nonce fails closed.
    let unknown_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": "never-issued-nonce-value",
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let (status, body) = credential_with_proof(&app, &token, standard_id, &unknown_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // First use of a fresh nonce succeeds and returns a standard credential.
    let (fresh_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let good_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": fresh_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token2 = issue_identity_access_token(&state, &user).await;
    let (status, body) = credential_with_proof(&app, &token2, standard_id, &good_proof).await;
    assert_eq!(status, StatusCode::OK);
    let credential_jwt = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let payload_part = credential_jwt.split('.').nth(1).unwrap();
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(payload_part).expect("credential must decode");
    let status_id = payload["vc"]["credentialStatus"]["id"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Atomic one-time replay: the exact same proof (same nonce) fails, and no
    // second credential is returned. A fresh access token proves the nonce,
    // not the token, is what blocks the replay.
    let replay_token = issue_identity_access_token(&state, &user).await;
    let (status, body) = credential_with_proof(&app, &replay_token, standard_id, &good_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body.get("credentials").is_none(),
        "replay must not issue a second credential"
    );
    let stored = state
        .repo
        .get_vc_credential_status(&status_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.revoked, "original credential record must remain");

    // A fresh nonce still works after a replay: the block is per-nonce.
    let (fresh2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let good_proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": fresh2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token3 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token3, standard_id, &good_proof2).await;
    assert_eq!(status, StatusCode::OK);

    // Failed validation does not burn the nonce: a proof with the wrong
    // audience fails, then the same nonce with the correct audience succeeds.
    let (retry_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let wrong_aud_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://wrong.example.com",
            "iat": util::now_seconds(),
            "nonce": retry_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token4 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token4, standard_id, &wrong_aud_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let retry_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": retry_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token5 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token5, standard_id, &retry_proof).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a validation failure must not consume the nonce"
    );

    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_expiry_and_concurrent_replay_fail_closed() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("expiry-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let standard_id = "qid_identity_jwt_vc_json";

    // Expiry without sleeping: backdate the cached issue time past the TTL.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let key = qid_vc::oid4vci_nonce_key("test", &nonce);
    let expired_issued_at = util::now_seconds()
        .saturating_sub(qid_vc::OID4VCI_NONCE_TTL_SECONDS + 1)
        .to_string()
        .into_bytes();
    state
        .shared_cache
        .set(&key, expired_issued_at, qid_vc::OID4VCI_NONCE_TTL_SECONDS)
        .unwrap();
    let expired_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token = issue_identity_access_token(&state, &user).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [expired_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Concurrent replay: two simultaneous uses of one nonce yield exactly one success.
    let (shared_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let shared_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": shared_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token_a = issue_identity_access_token(&state, &user).await;
    let token_b = issue_identity_access_token(&state, &user).await;
    let send = |token: String, proof: String| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/credential")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "credential_configuration_id": standard_id,
                        "proofs": { "jwt": [proof] }
                    })
                    .to_string(),
                ))
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    let (first, second) = tokio::join!(
        send(token_a, shared_proof.clone()),
        send(token_b, shared_proof.clone())
    );
    let mut outcomes = vec![first, second];
    outcomes.sort_by_key(|status| status.as_u16());
    assert_eq!(
        outcomes,
        vec![StatusCode::OK, StatusCode::BAD_REQUEST],
        "atomic take must allow exactly one concurrent use"
    );
    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_hidden_with_symmetric_issuer() {
    let (app, _state, _user, db) = setup().await;
    assert_eq!(
        _state.vc_issuer_signers["test"].algorithm(),
        "HS256",
        "this fixture must keep the symmetric issuer signer"
    );
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert!(
        metadata.get("nonce_endpoint").is_none(),
        "symmetric issuer must not advertise a nonce endpoint"
    );
    let nonce_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let nonce_response = app.clone().oneshot(nonce_request).await.unwrap();
    assert_eq!(nonce_response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[test]
fn dc_sd_jwt_format_serializes_with_plus() {
    let format = qid_vc::CredentialFormat::DcSdJwt;
    let value = serde_json::to_value(&format).unwrap();
    assert_eq!(value, serde_json::json!("dc+sd-jwt"));
    let decoded: qid_vc::CredentialFormat = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, qid_vc::CredentialFormat::DcSdJwt);
}

#[tokio::test]
async fn dc_sd_jwt_metadata_and_type_document_share_stable_vct() {
    let (app, _, _, db) = setup_es256_issuer_app().await;
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let config_id = "qid_identity_dc_sd_jwt";
    let config = &metadata["credential_configurations_supported"][config_id];
    assert!(config.is_object(), "dc+sd-jwt config must be advertised");
    assert_eq!(config["format"], "dc+sd-jwt");
    assert_eq!(config["scope"], "qid_identity");
    assert_eq!(
        config["cryptographic_binding_methods_supported"],
        serde_json::json!(["jwk"])
    );
    let signing = config["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let proof_algs = config["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    for expected in ["ES256", "EdDSA", "RS256"] {
        assert!(proof_algs.contains(&expected));
    }
    let vct = config["vct"].as_str().expect("vct must be advertised");
    assert_eq!(vct, "https://id.example.com/vc/v1/types/qid_identity/v1");
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com"));
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com/"));
    // OID4VCI: config-top-level vct only; credential_metadata carries claim
    // path/display(name/locale) with no nested vct and no draft sd.
    let credential_metadata = &config["credential_metadata"];
    assert!(
        credential_metadata.get("vct").is_none(),
        "credential_metadata must not nest vct"
    );
    for claim in credential_metadata["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("mandatory").is_some());
        assert!(
            claim.get("sd").is_none(),
            "OID4VCI credential_metadata must not carry draft sd"
        );
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("name").is_some());
            assert!(display.get("label").is_none());
        }
    }
    let paths = credential_metadata["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"][0].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    for expected in ["sub", "email", "name", "qid_status"] {
        assert!(paths.contains(&expected.to_string()), "missing {expected}");
    }
    // Type Metadata document shares the same stable vct.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(type_response.status(), StatusCode::OK);
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_doc: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_doc["vct"], vct);
        assert_eq!(type_doc["name"], "Qid Identity");
        assert!(type_doc.get("description").is_some());
        // Draft-28: claim display uses label/locale, never name.
        for claim in type_doc["claims"].as_array().unwrap() {
            assert!(claim.get("path").is_some());
            assert!(claim.get("sd").is_some());
            assert!(claim.get("mandatory").is_some());
            for display in claim["display"].as_array().unwrap() {
                assert!(display.get("label").is_some());
                assert!(display.get("name").is_none());
            }
        }
        let type_paths = type_doc["claims"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["path"][0].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        assert_eq!(type_paths, paths);
        let by_path = |name: &str| {
            type_doc["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["path"][0] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(by_path("sub")["sd"], "always");
        assert_eq!(by_path("sub")["mandatory"], true);
        assert_eq!(by_path("email")["sd"], "always");
        assert_eq!(by_path("email")["mandatory"], false);
        assert_eq!(by_path("name")["sd"], "always");
        assert_eq!(by_path("name")["mandatory"], false);
        assert_eq!(by_path("qid_status")["sd"], "never");
    }
    // Symmetric issuers must hide the opt-in config while keeping the private one.
    let (sym_app, sym_state, _, sym_db) = setup().await;
    assert_eq!(sym_state.vc_issuer_signers["test"].algorithm(), "HS256");
    let sym_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let sym_response = sym_app.oneshot(sym_request).await.unwrap();
    assert_eq!(sym_response.status(), StatusCode::OK);
    let sym_bytes = sym_response.into_body().collect().await.unwrap().to_bytes();
    let sym_metadata: serde_json::Value = serde_json::from_slice(&sym_bytes).unwrap();
    assert!(
        sym_metadata["credential_configurations_supported"]
            .get(config_id)
            .is_none()
    );
    assert_eq!(
        sym_metadata["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc"
    );
    db.close().await;
    sym_db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_issues_compact_credential_with_disclosures_and_status() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-sd-jwt-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let expected_x = holder.public_jwk.x.clone().unwrap();
    let config_id = "qid_identity_dc_sd_jwt";
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": config_id,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body.get("format").is_none());
    let compact = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        compact.ends_with('~'),
        "compact must retain the final separator"
    );
    assert!(!compact.contains("..~"), "no empty disclosure segment");
    let parts: Vec<&str> = compact.split('~').collect();
    assert!(parts.last().unwrap().is_empty());
    let disclosures = &parts[1..parts.len() - 1];
    assert!(!disclosures.is_empty());
    let issuer_jwt = parts[0];
    assert_eq!(issuer_jwt.split('.').count(), 3);
    let header: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').next().unwrap()).unwrap();
    assert_eq!(header["typ"], "dc+sd-jwt");
    assert_eq!(header["alg"], "ES256");
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').nth(1).unwrap()).unwrap();
    assert_eq!(payload["iss"], "https://id.example.com");
    assert!(
        payload.get("sub").is_none(),
        "sub must be disclosed, not clear"
    );
    assert_eq!(
        payload["status"]["status_list"]["idx"],
        serde_json::json!(0),
        "first credential for the issuer takes status list index 0"
    );
    assert_eq!(
        payload["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    assert_eq!(
        payload["vct"],
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(payload["_sd_alg"], "sha-256");
    assert_eq!(payload["cnf"]["jwk"]["x"], expected_x);
    assert_eq!(payload["cnf"]["jwk"]["kty"], "EC");
    let sd_digests = payload["_sd"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(sd_digests.len(), disclosures.len());
    let mut seen_salts = std::collections::HashSet::new();
    let mut opened = std::collections::BTreeMap::new();
    for disclosure in disclosures {
        let digest = qid_core::util::sha256_base64url(disclosure.as_bytes());
        assert!(
            sd_digests.contains(&digest),
            "disclosure must open its digest"
        );
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        let triple = parsed.as_array().unwrap();
        assert_eq!(triple.len(), 3);
        let salt = triple[0].as_str().unwrap().to_string();
        assert!(seen_salts.insert(salt.clone()), "salts must be unique");
        // 128-bit salts are 16 bytes base64url-encoded without padding.
        let salt_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            salt.as_bytes(),
        )
        .unwrap();
        assert_eq!(salt_bytes.len(), 16);
        let name = triple[1].as_str().unwrap().to_string();
        opened.insert(name, triple[2].clone());
    }
    assert_eq!(opened["sub"], serde_json::json!("vc-user"));
    assert_eq!(
        opened.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(opened.get("name"), Some(&serde_json::json!("VC User")));
    assert!(!opened.contains_key("iss"));
    assert!(!opened.contains_key("cnf"));
    assert!(!opened.contains_key("vct"));
    let qid_status = &payload["qid_status"];
    let status_id = qid_status["credential_id"].as_str().unwrap().to_string();
    assert!(!status_id.is_empty());
    // qid custom pointer is status_endpoint, never a Token Status List member.
    assert!(
        qid_status.get("status_list_uri").is_none(),
        "must not imply Token Status List"
    );
    assert_eq!(
        qid_status["status_endpoint"],
        format!("https://id.example.com/vc/v1/status/{status_id}")
    );
    let status_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/status/{status_id}"))
        .body(Body::empty())
        .unwrap();
    let status_response = app.clone().oneshot(status_request).await.unwrap();
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_bytes = status_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let status_body: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_body["credential_id"], status_id);
    assert_eq!(status_body["revoked"], false);
    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_rejects_replay_and_unsupported_input() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-replay-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let config_id = "qid_identity_dc_sd_jwt";

    async fn credential_with(
        app: &Router,
        access_token: &str,
        value: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, body)
    }

    // Successful issuance first; the same proof must then replay-fail.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let good = serde_json::json!({
        "credential_configuration_id": config_id,
        "proofs": { "jwt": [proof.clone()] }
    });
    let (status, _) = credential_with(&app, &token, good).await;
    assert_eq!(status, StatusCode::OK);
    let replay_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &replay_token,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Two proofs are rejected: exactly one is required.
    let (nonce2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token2 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token2,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof2.clone(), proof2] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Unknown configuration and private-only fields are rejected fail-closed.
    let (nonce3, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof3 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce3,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token3 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token3,
        serde_json::json!({
            "credential_configuration_id": "unknown_configuration",
            "proofs": { "jwt": [proof3] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    let (nonce4, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof4 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce4,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token4 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token4,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof4] },
            "holder_jwk": { "kty": "EC" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Nonstandard claims member is rejected; issuance always covers sub/email/name.
    let (nonce5, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof5 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce5,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token5 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token5,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "claims": ["email"],
            "proofs": { "jwt": [proof5] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Direct deserialization also denies claims and unknown members.
    assert!(
        serde_json::from_value::<qid_vc::DcSdJwtCredentialRequest>(serde_json::json!({
            "credential_configuration_id": config_id,
            "claims": ["sub"],
            "proofs": { "jwt": ["x"] }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<qid_vc::DcSdJwtCredentialRequest>(serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": ["x"] },
            "format": "dc+sd-jwt"
        }))
        .is_err()
    );

    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_request_includes_all_available_identity_claims() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-claims-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = body["credentials"][0]["credential"].as_str().unwrap();
    let parts: Vec<&str> = compact.split('~').collect();
    let mut opened = std::collections::BTreeMap::new();
    for disclosure in &parts[1..parts.len() - 1] {
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        opened.insert(parsed[1].as_str().unwrap().to_string(), parsed[2].clone());
    }
    // Each available supported claim is present without a request claims member.
    assert_eq!(opened["sub"], serde_json::json!("vc-user"));
    assert_eq!(
        opened.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(opened.get("name"), Some(&serde_json::json!("VC User")));
    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_rejects_missing_scope_and_wrong_audience() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-scope-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);

    // Missing qid_identity scope fails with the shared invalid_token gate.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let scoped = issue_access_token_with_scopes(&state, &user, &["openid".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {scoped}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_token");

    // Wrong audience is rejected by the same shared gate.
    let audiences = vec!["api://other".to_string()];
    let (other_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&audiences),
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
    let (nonce2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let request2 = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {other_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof2] }
            })
            .to_string(),
        ))
        .unwrap();
    let response2 = app.clone().oneshot(request2).await.unwrap();
    assert_eq!(response2.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_status_persists_before_signing_with_token_status_list_pointer() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-persist-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let issuer_jwt = compact.split('~').next().unwrap();
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').nth(1).unwrap()).unwrap();
    let status_id = payload["qid_status"]["credential_id"].as_str().unwrap();
    let status_endpoint = payload["qid_status"]["status_endpoint"].as_str().unwrap();
    // Persisted record matches the signed JWT pointer.
    let record = state
        .repo
        .get_vc_credential_status(status_id)
        .await
        .unwrap()
        .expect("dc status persisted after signing");
    assert_eq!(record.subject, user.id);
    // The record is stored before signing so the payload can carry the
    // assigned Token Status List index, which must match the record.
    let idx = payload["status"]["status_list"]["idx"].as_u64().unwrap();
    assert_eq!(record.status_list_index, Some(idx));
    assert!(
        payload["status"]["status_list"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/vc/v1/status-list/test")
    );
    assert_eq!(
        format!("https://id.example.com/vc/v1/status/{status_id}"),
        status_endpoint
    );
    assert_eq!(record.status_list_uri, status_endpoint);
    assert_eq!(record.issued_at, payload["iat"].as_u64().unwrap());
    assert_eq!(record.expires_at, payload["exp"].as_u64().unwrap());

    // A replayed proof fails before any new status record could be stored.
    let replay_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let replay_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {replay_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": ["invalid"] }
            })
            .to_string(),
        ))
        .unwrap();
    let replay_response = app.clone().oneshot(replay_request).await.unwrap();
    assert_eq!(replay_response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[test]
fn dc_sd_jwt_configuration_uses_no_example_vct() {
    let canonical = qid_vc::dc_sd_jwt_configuration("https://id.example.com", "ES256");
    let serialized = serde_json::to_string(&canonical).unwrap();
    assert!(!serialized.contains("example.com/vc") || serialized.contains("id.example.com/vc"));
    // The canonical builder derives vct from the deployment base URL.
    assert_eq!(
        canonical.vct.as_deref().unwrap(),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    let default = qid_vc::default_credential_configurations();
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("https://example.com"),
        "default helpers must not embed fake example VCTs"
    );
}

#[tokio::test]
async fn dc_sd_jwt_validates_with_independent_identity_kit_parser() {
    use identity_kit::jose::{DefaultVerifier, Jwk as IdentityJwk};
    use identity_kit::resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole};
    use identity_kit::sd_jwt_vc::{
        SdJwt, SdJwtCredentialValidator, SdJwtValidationOptions, SdJwtVc, TYP,
    };
    use identity_kit::vc::validation::StatusPolicy;

    struct StaticIssuerResolver {
        issuer: String,
        kid: String,
        key: IdentityJwk,
    }

    #[async_trait::async_trait]
    impl KeyResolver for StaticIssuerResolver {
        async fn resolve_key(
            &self,
            key: &KeyReference,
            _role: KeyRole,
        ) -> Result<IdentityJwk, KeyResolutionError> {
            match key {
                KeyReference::Jwks { issuer, kid }
                    if issuer.as_str().trim_end_matches('/')
                        == self.issuer.trim_end_matches('/')
                        && kid == &self.kid =>
                {
                    Ok(self.key.clone())
                }
                _ => Err(KeyResolutionError::unsupported(key)),
            }
        }
    }

    let (app, state, user, db) = setup_es256_issuer_app().await;
    let issuer_jwk_value = state.jwks["keys"][0].clone();
    let issuer_kid = issuer_jwk_value["kid"].as_str().unwrap().to_string();
    let issuer_ik: IdentityJwk =
        serde_json::from_value(issuer_jwk_value).expect("issuer JWK must parse with identity-kit");

    let holder = generate_es256("dc-sd-jwt-identity-kit-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let expected_vct = qid_vc::dc_sd_jwt_vct("https://id.example.com");
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();

    // Compact profile: trailing `~`, no empty disclosure, no key binding at issuance.
    assert!(
        compact.ends_with('~'),
        "compact must retain the final separator"
    );
    assert!(!compact.contains("..~"), "no empty disclosure segment");
    let raw_parts: Vec<&str> = compact.split('~').collect();
    assert!(raw_parts.last().unwrap().is_empty());
    assert!(raw_parts.len() > 2, "credential must carry disclosures");

    // Independent SD-JWT parsing (RFC 9901 §7.1 steps 3-5) and VC typing.
    let sd_jwt = SdJwt::parse(&compact).expect("compact must parse as SD-JWT");
    assert!(
        sd_jwt.key_binding_jwt().is_none(),
        "issuance carries no key binding JWT"
    );
    assert!(!sd_jwt.disclosures().is_empty());
    let credential = SdJwtVc::from_sd_jwt(sd_jwt.clone()).expect("must parse as SD-JWT VC");
    assert_eq!(credential.header().typ.as_deref(), Some(TYP));
    assert_eq!(credential.header().typ.as_deref(), Some("dc+sd-jwt"));

    // Type/profile and issuer.
    assert_eq!(credential.claims().vct, expected_vct);
    assert_eq!(
        credential.claims().iss.as_deref(),
        Some("https://id.example.com")
    );

    // Selectively disclosed identity claims reconstructed from digests.
    assert_eq!(
        credential.claims().sub.as_deref(),
        Some("vc-user"),
        "sub must be disclosed, not clear"
    );
    assert_eq!(
        credential.claims().claims.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(
        credential.claims().claims.get("name"),
        Some(&serde_json::json!("VC User"))
    );
    let raw_issuer_jwt = compact.split('~').next().unwrap();
    let raw_issuer_payload =
        qid_core::jwt::decode_jwt_json_part(raw_issuer_jwt.split('.').nth(1).unwrap())
            .expect("issuer payload must decode");
    assert!(
        raw_issuer_payload.get("sub").is_none(),
        "issuer JWT must not carry sub in the clear"
    );

    // Holder binding: `cnf.jwk` is the holder's public key.
    let holder_ik: IdentityJwk = serde_json::from_value(
        serde_json::to_value(&holder.public_jwk).expect("holder JWK must serialize"),
    )
    .expect("holder JWK must parse with identity-kit");
    let cnf_key = credential
        .holder_key()
        .expect("cnf.jwk holder key must be present");
    assert_eq!(
        cnf_key.thumbprint_sha256().expect("cnf thumbprint"),
        holder_ik.thumbprint_sha256().expect("holder thumbprint"),
        "cnf.jwk must be the holder key"
    );

    // qid status pointer stays addressable and is never a Token Status List member.
    let qid_status = credential.payload()["qid_status"].clone();
    let status_id = qid_status["credential_id"].as_str().unwrap().to_string();
    assert!(!status_id.is_empty());
    assert_eq!(
        qid_status["status_endpoint"],
        serde_json::json!(format!("https://id.example.com/vc/v1/status/{status_id}"))
    );

    // Strongest practical validation: independent parser plus signature, time,
    // and issuer-binding checks over an explicit trusted issuer key.
    let resolver = StaticIssuerResolver {
        issuer: "https://id.example.com".to_string(),
        kid: issuer_kid,
        key: issuer_ik.clone(),
    };
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let options = SdJwtValidationOptions::new().with_status(StatusPolicy::SkipAll);
    let validated = validator
        .validate(&sd_jwt, &options)
        .await
        .expect("identity-kit validator must accept the issued credential");
    assert_eq!(validated.credential.claims().vct, expected_vct);

    // Direct JWS verification with the explicit issuer public key also holds.
    let decoded = sd_jwt.jwt().decode().expect("issuer JWT must decode");
    decoded
        .verify(&DefaultVerifier, &issuer_ik)
        .expect("issuer signature must verify against the explicit key");

    // Tampering is rejected: flipping one signature character breaks validation.
    let signature_start = raw_issuer_jwt.rfind('.').unwrap() + 1;
    let first_signature_char = &compact[signature_start..signature_start + 1];
    let replacement = if first_signature_char == "A" {
        "B"
    } else {
        "A"
    };
    let mut tampered = compact.clone();
    tampered.replace_range(signature_start..signature_start + 1, replacement);
    let tampered_sd = SdJwt::parse(&tampered).expect("tampered form must still parse");
    let tampered_resolver = StaticIssuerResolver {
        issuer: "https://id.example.com".to_string(),
        kid: state.jwks["keys"][0]["kid"].as_str().unwrap().to_string(),
        key: issuer_ik,
    };
    let tampered_validator = SdJwtCredentialValidator::new(tampered_resolver, DefaultVerifier);
    assert!(
        tampered_validator
            .validate(&tampered_sd, &options)
            .await
            .is_err(),
        "tampered signature must not validate"
    );

    db.close().await;
}

#[tokio::test]
async fn http_base_hides_dc_sd_jwt_routes_but_keeps_other_formats() {
    const HTTP_BASE: &str = "http://id.example.com:8080";
    // Start from the ES256 issuer app, then set only the public base to http.
    let (app, state, user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut.plan.public_base_url = HTTP_BASE.to_string();
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    // OID4VCI issuer metadata still advertises the standard and private
    // formats, but hides the opt-in dc+sd-jwt configuration on an http base.
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    let supported = &metadata["credential_configurations_supported"];
    assert!(
        supported.get("qid_identity_dc_sd_jwt").is_none(),
        "http base must not advertise dc+sd-jwt"
    );
    let jwt_vc_json = &supported["qid_identity_jwt_vc_json"];
    assert!(jwt_vc_json.is_object(), "http base retains jwt_vc_json");
    assert_eq!(jwt_vc_json["format"], "jwt_vc_json");
    let signing = jwt_vc_json["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let private = &supported["qid_identity_sd_jwt"];
    assert!(private.is_object(), "http base retains private format");
    assert_eq!(private["format"], "qid_sd_jwt_vc");
    // No advertised configuration carries the http Type Metadata URL as a vct;
    // the http base itself remains in operational endpoints (credential,
    // jwks, nonce) and is not treated as a leak.
    assert!(
        !serde_json::to_string(supported)
            .unwrap()
            .contains(&format!("{HTTP_BASE}/vc/v1/types/qid_identity/v1")),
        "http base must not advertise an http vct"
    );

    // Type Metadata is hidden with a sanitized 404, not a 400
    // malformed-client-request, and never reveals the configured base URL.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(
            type_response.status(),
            StatusCode::NOT_FOUND,
            "http base must hide Type Metadata with 404 for {uri}"
        );
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_body: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_body["error"], "invalid_request");
        let raw = serde_json::to_string(&type_body).unwrap();
        assert!(
            !raw.contains(HTTP_BASE),
            "Type Metadata 404 must stay sanitized for {uri}"
        );
        assert!(
            !raw.contains("id.example.com:8080"),
            "Type Metadata 404 must not leak host and port for {uri}"
        );
    }

    // A syntactically valid dc+sd-jwt credential request is rejected before
    // credentials are minted, with a sanitized error that hides the base URL.
    let holder = generate_es256("http-base-dc-sd-jwt-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let dc_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let dc_response = app.clone().oneshot(dc_request).await.unwrap();
    assert_eq!(
        dc_response.status(),
        StatusCode::BAD_REQUEST,
        "http base must reject dc+sd-jwt issuance"
    );
    let dc_bytes = dc_response.into_body().collect().await.unwrap().to_bytes();
    let dc_body: serde_json::Value = serde_json::from_slice(&dc_bytes).unwrap();
    assert_eq!(dc_body["error"], "invalid_request");
    let dc_raw = serde_json::to_string(&dc_body).unwrap();
    assert!(
        !dc_raw.contains(HTTP_BASE),
        "dc+sd-jwt rejection must stay sanitized"
    );
    assert!(
        !dc_raw.contains("id.example.com:8080"),
        "dc+sd-jwt rejection must not leak host and port"
    );

    // The gate must not disable other formats: jwt_vc_json still issues on
    // the same http base with a fresh nonce.
    let jwt_holder = generate_es256("http-base-jwt-vc-json-holder").unwrap();
    let jwt_stripped = stripped_public_jwk(&jwt_holder.public_jwk);
    let jwt_proof = sign_proof_with_fresh_nonce(
        &app,
        &jwt_holder.private_pem,
        jwt_stripped,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let jwt_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_jwt_vc_json",
                "proofs": { "jwt": [jwt_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let jwt_response = app.clone().oneshot(jwt_request).await.unwrap();
    assert_eq!(
        jwt_response.status(),
        StatusCode::OK,
        "http base must keep jwt_vc_json issuance working"
    );
    let jwt_bytes = jwt_response.into_body().collect().await.unwrap().to_bytes();
    let jwt_body: serde_json::Value = serde_json::from_slice(&jwt_bytes).unwrap();
    assert!(
        jwt_body["credentials"][0]["credential"].as_str().is_some(),
        "jwt_vc_json credential must be minted on http base"
    );

    db.close().await;
}

fn inflate_token_status_lst(lst: &str) -> Vec<u8> {
    use std::io::Read;
    let compressed = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        lst.as_bytes(),
    )
    .unwrap();
    let mut decoder = flate2::read::ZlibDecoder::new(&compressed[..]);
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).unwrap();
    bytes
}

fn token_status_bit_is_set(bitstring: &[u8], index: usize) -> bool {
    bitstring[index / 8] & (1 << (index % 8)) != 0
}

fn decode_jwt_header(token: &str) -> serde_json::Value {
    let header_part = token.split('.').next().unwrap();
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        header_part.as_bytes(),
    )
    .unwrap();
    serde_json::from_slice(&decoded).unwrap()
}

async fn issue_private_credential(
    app: &Router,
    access_token: &str,
    holder_label: &str,
    nonce: &str,
) -> serde_json::Value {
    let holder_key = generate_es256(holder_label).unwrap();
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub", "email", "name"],
                "selectively_disclosed_claims": ["email"],
                "lifetime_seconds": 900,
                "holder_jwk": holder_key.public_jwk,
                "proof": { "jwt": proof },
                "nonce": nonce
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn issued_private_credential_embeds_token_status_list_pointer() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;

    let first = issue_private_credential(
        &app,
        &access_token,
        "status-list-first",
        "status-list-nonce-1",
    )
    .await;
    let first_jwt = first["credential"].as_str().unwrap();
    let first_vc = state.vc_issuer_signers["test"]
        .decode_signature_only(first_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    assert_eq!(
        first_vc["status"]["status_list"]["idx"], 0,
        "first credential of the issuer takes index 0"
    );
    assert_eq!(
        first_vc["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    // Legacy per-credential status fields stay intact.
    assert_eq!(
        first_vc["status"]["status_list_uri"],
        format!(
            "https://id.example.com/vc/v1/status/{}",
            first_vc["status"]["credential_id"].as_str().unwrap()
        )
    );

    let second = issue_private_credential(
        &app,
        &access_token,
        "status-list-second",
        "status-list-nonce-2",
    )
    .await;
    let second_jwt = second["credential"].as_str().unwrap();
    let second_vc = state.vc_issuer_signers["test"]
        .decode_signature_only(second_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    assert_eq!(second_vc["status"]["status_list"]["idx"], 1);
    assert_eq!(
        second_vc["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    db.close().await;
}

#[tokio::test]
async fn token_status_list_endpoint_serves_signed_list_and_reflects_revocation() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let issued = issue_private_credential(
        &app,
        &access_token,
        "status-list-endpoint",
        "status-list-nonce-3",
    )
    .await;
    let credential_jwt = issued["credential"].as_str().unwrap();
    let vc = state.vc_issuer_signers["test"]
        .decode_signature_only(credential_jwt)
        .unwrap()
        .claims
        .extra["vc"]
        .clone();
    let credential_id = vc["status"]["credential_id"].as_str().unwrap().to_string();
    let idx = vc["status"]["status_list"]["idx"].as_u64().unwrap() as usize;

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/test")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    assert_eq!(
        list_response.headers()["content-type"],
        "application/statuslist+jwt"
    );
    let list_bytes = list_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let list_jwt = String::from_utf8(list_bytes.to_vec()).unwrap();

    let header = decode_jwt_header(&list_jwt);
    assert_eq!(header["typ"], "statuslist+jwt");
    // Signature verifies with the realm's VC issuer key.
    let list_claims = state.vc_issuer_signers["test"]
        .decode_signature_only(&list_jwt)
        .unwrap()
        .claims;
    assert_eq!(list_claims.iss.as_deref(), Some("https://id.example.com"));
    // Draft section 5.1: `sub` equals the list URI carried in credentials.
    assert_eq!(
        list_claims.sub.as_deref(),
        Some(vc["status"]["status_list"]["uri"].as_str().unwrap())
    );
    assert_eq!(list_claims.extra["status_list"]["bits"], 1);
    assert_eq!(
        list_claims.exp.unwrap() - list_claims.iat.unwrap(),
        300,
        "status list lifetime is iat + 300"
    );
    let before =
        inflate_token_status_lst(list_claims.extra["status_list"]["lst"].as_str().unwrap());
    assert!(
        !token_status_bit_is_set(&before, idx),
        "credential bit is clear before revocation"
    );

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{credential_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "account_closed" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let list_request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/test")
        .body(Body::empty())
        .unwrap();
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let list_bytes = list_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let list_claims = state.vc_issuer_signers["test"]
        .decode_signature_only(String::from_utf8(list_bytes.to_vec()).unwrap().as_str())
        .unwrap()
        .claims;
    let after = inflate_token_status_lst(list_claims.extra["status_list"]["lst"].as_str().unwrap());
    assert!(
        token_status_bit_is_set(&after, idx),
        "credential bit is set after revocation"
    );
    db.close().await;
}

#[tokio::test]
async fn token_status_list_endpoint_returns_404_for_unknown_realm() {
    let (app, _state, _user, db) = setup().await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/status-list/no-such-realm")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
