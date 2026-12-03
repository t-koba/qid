#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{models::User, state::SharedState, test_helpers, util};
use qid_crypto::{LocalSigner, jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use tempfile::TempDir;
use tokio::sync::OnceCell;
use tower::ServiceExt;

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
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        "vc-client",
        "test",
        &["openid".to_string(), "qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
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
    use qid_core::{error::QidError, models::AccessToken};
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
        let record: AccessToken = serde_json::from_value(serde_json::json!({
            "jti": jti, "family_id": null, "user_id": "vc-user",
            "client_id": "vc-client", "realm_id": "test", "scopes": ["qid_identity"],
            "audience": audiences, "resource": resources, "token_format": "opaque",
            "expires_at": util::now_seconds() + 300, "issued_at": util::now_seconds(),
            "revoked": false
        }))
        .unwrap();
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
