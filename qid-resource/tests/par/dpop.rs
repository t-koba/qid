//! RFC 9449 DPoP binding for pushed authorization requests.

use super::common::sql_repo;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use qid_core::{
    models::{Client, ClientType},
    state::SharedState,
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
use tower::ServiceExt;

// ── RFC 9449 section 10.1 PAR DPoP binding ──────────────────────────────
// Only the behavior below is claimed: PAR accepts `dpop_jkt`, validates a
// `DPoP` proof header for POST /oauth2/par, requires equality when both
// appear, and persists the chosen thumbprint in the stored PAR payload.

async fn setup_with_dpop() -> (axum::Router, std::sync::Arc<SharedState<SqlRepository>>) {
    setup_with_dpop_nonce(false).await
}

async fn setup_with_dpop_nonce(
    require_nonce: bool,
) -> (axum::Router, std::sync::Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = require_nonce;
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com/realm/".into();
    config.realms.push(other);
    let repo = std::sync::Arc::new(sql_repo("qid_test_resource_par").await);
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_client(&Client {
        id: "par-client-id".to_string(),
        realm_id: "test".to_string(),
        client_id: "par-client".to_string(),
        client_type: ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        client_secret_hash: Some(qid_core::util::client_secret_hash("secret")),
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: Vec::new(),
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    })
    .await
    .unwrap();
    let signer = std::sync::Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state =
        std::sync::Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    let app = qid_resource::resource_routes(&state.paths).with_state(state.clone());
    (app, state)
}

fn par_dpop_key(id: &str) -> (String, qid_crypto::Jwk) {
    let generated = qid_crypto::jwk::generate_es256(id).unwrap();
    (generated.private_pem, generated.public_jwk)
}

fn par_dpop_proof(jti: &str, htu: &str, key: &(String, qid_crypto::Jwk)) -> String {
    par_dpop_proof_with_nonce(jti, htu, key, None)
}

fn par_dpop_proof_with_nonce(
    jti: &str,
    htu: &str,
    key: &(String, qid_crypto::Jwk),
    nonce: Option<&str>,
) -> String {
    let mut payload = serde_json::json!({
        "jti": jti,
        "htm": "POST",
        "htu": htu,
        "iat": qid_core::util::now_seconds(),
    });
    if let Some(nonce) = nonce {
        payload["nonce"] = serde_json::Value::String(nonce.to_string());
    }
    qid_crypto::jwt::sign_es256_jwt_with_jwk_header(key.0.as_bytes(), &key.1, "dpop+jwt", &payload)
        .unwrap()
}

fn par_basic_auth() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("par-client:secret")
    )
}

async fn push_par(
    app: axum::Router,
    body: serde_json::Value,
    dpop: Option<String>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/par")
        .header("Content-Type", "application/json")
        .header("Authorization", par_basic_auth());
    if let Some(proof) = dpop {
        builder = builder.header("DPoP", proof);
    }
    let request = builder.body(Body::from(body.to_string())).unwrap();
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::json!({}));
    (status, json)
}

#[tokio::test]
async fn par_accepts_pushed_dpop_jkt_parameter() {
    let (app, state) = setup_with_dpop().await;
    let (_, jwk) = par_dpop_key("par-jkt-param");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap();
    let (status, body) = push_par(
        app,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "dpop_jkt": jkt,
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = state
        .repo
        .get_par_request(body["request_uri"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.params_json["dpop_jkt"], jkt);
}

#[tokio::test]
async fn par_binds_validated_dpop_proof_header() {
    let (app, state) = setup_with_dpop().await;
    let key = par_dpop_key("par-proof-header");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&key.1).unwrap();
    let proof = par_dpop_proof(
        "par-proof-header-jti",
        "https://id.example.com/oauth2/par",
        &key,
    );
    let (status, body) = push_par(
        app,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
        }),
        Some(proof),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = state
        .repo
        .get_par_request(body["request_uri"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.params_json["dpop_jkt"], jkt);
}

#[tokio::test]
async fn par_requires_equality_when_both_dpop_inputs_appear() {
    let (app, _) = setup_with_dpop().await;
    let key = par_dpop_key("par-both-match");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&key.1).unwrap();
    let proof = par_dpop_proof(
        "par-both-match-jti",
        "https://id.example.com/oauth2/par",
        &key,
    );
    let (status, _) = push_par(
        app.clone(),
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "dpop_jkt": jkt,
        }),
        Some(proof),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let other = par_dpop_key("par-both-mismatch");
    let other_proof = par_dpop_proof(
        "par-both-mismatch-jti",
        "https://id.example.com/oauth2/par",
        &other,
    );
    let (status, body) = push_par(
        app,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "dpop_jkt": jkt,
        }),
        Some(other_proof),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.get("request_uri").is_none());
}

#[tokio::test]
async fn par_rejects_invalid_dpop_jkt_and_proof() {
    let (app, _) = setup_with_dpop().await;
    let (status, body) = push_par(
        app.clone(),
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
            "dpop_jkt": "not-a-thumbprint",
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad request: invalid dpop_jkt");

    let key = par_dpop_key("par-bad-proof");
    let bad_proof = par_dpop_proof(
        "par-bad-proof-jti",
        "https://id.example.com/oauth2/token",
        &key,
    );
    let (status, body) = push_par(
        app,
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
        }),
        Some(bad_proof),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad request: invalid DPoP proof");
}

#[tokio::test]
async fn par_dpop_nonce_challenge_allows_a_valid_retry() {
    let (app, state) = setup_with_dpop_nonce(true).await;
    let key = par_dpop_key("par-proof-nonce");
    let htu = "https://id.example.com/oauth2/par";
    let initial_proof = par_dpop_proof("par-proof-nonce-initial", htu, &key);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/oauth2/par")
        .header("Content-Type", "application/json")
        .header("Authorization", par_basic_auth())
        .header("DPoP", initial_proof)
        .body(Body::from(
            serde_json::json!({
                "client_id": "par-client",
                "response_type": "code",
                "redirect_uri": "https://app.example.com/callback",
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let nonce = response
        .headers()
        .get("DPoP-Nonce")
        .expect("nonce challenge should provide a retry nonce")
        .to_str()
        .unwrap()
        .to_string();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "use_dpop_nonce");

    let retry = par_dpop_proof_with_nonce("par-proof-nonce-retry", htu, &key, Some(&nonce));
    let (status, body) = push_par(
        qid_resource::resource_routes(&state.paths).with_state(state.clone()),
        serde_json::json!({
            "client_id": "par-client",
            "response_type": "code",
            "redirect_uri": "https://app.example.com/callback",
        }),
        Some(retry),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let stored = state
        .repo
        .get_par_request(body["request_uri"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.params_json["dpop_jkt"],
        qid_crypto::jwk::jwk_thumbprint(&key.1).unwrap()
    );
}
