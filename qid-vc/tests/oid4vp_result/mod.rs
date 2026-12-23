//! Verifier result polling: pending, wallet acknowledgement without claims,
//! requester-bound reads, replay safety, failure handling and TTL expiry.

#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use qid_core::{
    cache::{MemoryCache, SharedCache},
    error::QidResult,
    models::User,
    state::SharedState,
    util,
};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use qid_oauth::endpoints::{TokenIssueClaims, issue_access_token};
use qid_storage::{SqlRepository, prelude::*};
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tower::ServiceExt;

#[path = "../common/mod.rs"]
mod common;

use common::{Fixture, TestDb, build_presentation};

const REQUEST_AUDIENCE: &str = "api://qid/vc-verifier-request";
const OTHER_AUDIENCE: &str = "api://qid/other";
const REQUEST_URI_BASE: &str = "https://id.example.com/vc/v1/verifier/request";
const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";
const FORM: &str = "application/x-www-form-urlencoded";
const QUERY_ID: &str = "qid_identity";

mod authorization;
mod expiry;
mod failure;
mod requester_binding;

async fn setup(
    ttl: u64,
) -> (
    Router,
    Arc<SharedState<SqlRepository>>,
    User,
    User,
    Fixture,
    TestDb,
) {
    let db = TestDb::new().await;
    let repo = Arc::new(db.repo.clone());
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
    let requester = User {
        id: "requester-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("requester@example.com".to_string()),
        email_verified: true,
        display_name: Some("Requester".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let other_user = User {
        id: "other-user".to_string(),
        realm_id: "verifier".to_string(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&requester).await.unwrap();
    repo.create_user(&other_user).await.unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = common::verifier_config(
        common::test_x5c(),
        common::VerifierLimits {
            session_ttl_seconds: ttl,
            ..Default::default()
        },
    );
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
    (app, state, requester, other_user, fixture, db)
}

async fn issue_token(
    state: &SharedState<SqlRepository>,
    user: &User,
    client_id: &str,
    audiences: &[String],
    cnf: Option<&serde_json::Value>,
) -> String {
    let (access_token, _) = issue_access_token(
        state,
        "https://id.example.com",
        user,
        client_id,
        &user.realm_id,
        &["openid".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(audiences),
            resource: None,
            authorization_details: None,
            cnf,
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

async fn post_initiation(app: Router, token: &str) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    (status, json)
}

async fn get_result(
    app: Router,
    state_token: &str,
    token: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/verifier/result/{state_token}"));
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn post_wallet(
    app: Router,
    state_token: &str,
    presentation: &str,
) -> axum::response::Response {
    let vp_token = serde_json::json!({ QUERY_ID: [presentation] }).to_string();
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/verifier/response")
            .header("content-type", FORM)
            .body(Body::from(common::form_body(&[
                ("state", state_token),
                ("vp_token", &vp_token),
            ])))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn response_json(
    response: axum::response::Response,
) -> (StatusCode, serde_json::Value, String) {
    let status = response.status();
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    (status, json, text)
}
