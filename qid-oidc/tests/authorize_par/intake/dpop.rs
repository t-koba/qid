//! RFC 9449 DPoP binding for pushed authorization requests.

use super::{setup, setup_with_dpop_nonce};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::Engine;
use http_body_util::BodyExt;
use qid_storage::prelude::*;
use tower::ServiceExt;

// ── RFC 9449 section 10.1 PAR DPoP binding ──────────────────────────────
// Only the behavior below is claimed: PAR accepts `dpop_jkt`, validates a
// `DPoP` proof header for POST /oauth2/par, requires equality when both
// appear, and persists the chosen thumbprint in the stored PAR payload.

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

fn parameters(jkt: Option<&str>) -> serde_json::Value {
    let mut params = serde_json::json!({
        "client_id": "par-client",
        "response_type": "code",
        "redirect_uri": "https://app.example.com/callback",
        "code_challenge": qid_core::util::sha256_base64url(crate::PKCE_VERIFIER),
        "code_challenge_method": "S256",
    });
    if let Some(key) = jkt {
        params["dpop_jkt"] = key.into();
    }
    params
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
    let (app, state) = setup().await;
    let (_, jwk) = par_dpop_key("par-jkt-param");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap();
    let (status, body) = push_par(app, parameters(Some(&jkt)), None).await;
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
    let (app, state) = setup().await;
    let key = par_dpop_key("par-proof-header");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&key.1).unwrap();
    let proof = par_dpop_proof(
        "par-proof-header-jti",
        "https://id.example.com/oauth2/par",
        &key,
    );
    let jwt = crate::signed_request_object(
        &state,
        "par-signed",
        "par-signer",
        serde_json::from_value(parameters(None)).unwrap(),
    )
    .await;
    let (input, signature) = jwt.rsplit_once('.').unwrap();
    let mut bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signature)
        .unwrap();
    bytes[0] ^= 1;
    let invalid = format!(
        "{input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    );
    let (status, _) = push_par(
        app.clone(),
        serde_json::json!({"client_id":"par-client", "request":invalid}),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = push_par(
        app,
        serde_json::json!({"client_id":"par-client", "request":jwt}),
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
    let (app, _) = setup().await;
    let key = par_dpop_key("par-both-match");
    let jkt = qid_crypto::jwk::jwk_thumbprint(&key.1).unwrap();
    let proof = par_dpop_proof(
        "par-both-match-jti",
        "https://id.example.com/oauth2/par",
        &key,
    );
    let (status, _) = push_par(app.clone(), parameters(Some(&jkt)), Some(proof)).await;
    assert_eq!(status, StatusCode::CREATED);

    let other = par_dpop_key("par-both-mismatch");
    let other_proof = par_dpop_proof(
        "par-both-mismatch-jti",
        "https://id.example.com/oauth2/par",
        &other,
    );
    let (status, body) = push_par(app, parameters(Some(&jkt)), Some(other_proof)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.get("request_uri").is_none());
}

#[tokio::test]
async fn par_rejects_invalid_dpop_jkt_and_proof() {
    let (app, _) = setup().await;
    let (status, body) = push_par(app.clone(), parameters(Some("not-a-thumbprint")), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad request: invalid dpop_jkt");

    let key = par_dpop_key("par-bad-proof");
    let bad_proof = par_dpop_proof(
        "par-bad-proof-jti",
        "https://id.example.com/oauth2/token",
        &key,
    );
    let (status, body) = push_par(app, parameters(None), Some(bad_proof)).await;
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
        .body(Body::from(parameters(None).to_string()))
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
        qid_oidc::provider::par_routes(&state.paths).with_state(state.clone()),
        parameters(None),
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
