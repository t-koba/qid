//! `direct_post` verifier-response tests: success, envelope shape,
//! session single-use, selective claims without leakage, and
//! signature/status failures.

#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{models::User, state::SharedState, util};
use qid_crypto::{LocalSigner, jwk::generate_es256};
use qid_storage::{SqlRepository, prelude::*};
use qid_vc::peek_oid4vp_session;
use std::sync::Arc;
use tower::ServiceExt;

#[path = "../common/mod.rs"]
mod common;

use common::{Fixture, TestDb, build_presentation, issue_request_token};

const CLIENT_ID: &str = "x509_san_dns:verifier.example.com";

const FORM: &str = "application/x-www-form-urlencoded";

const QUERY_ID: &str = "qid_identity";

async fn setup(
    max_presentation_bytes: usize,
) -> (
    Router,
    Arc<SharedState<SqlRepository>>,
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

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-vc"));
    let config = common::verifier_config(
        common::test_x5c(),
        common::VerifierLimits {
            max_presentation_bytes,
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
    (app, state, verifier_user, fixture, db)
}

async fn mint_session(
    app: Router,
    state: &Arc<SharedState<SqlRepository>>,
    user: &User,
) -> qid_vc::Oid4VpSessionTokens {
    // Park both the session and its pending result through the real
    // initiation endpoint, exactly as a wallet flow would.
    let token = issue_request_token(state, user).await;
    let initiation = app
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
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let state_token = json["state"].as_str().unwrap().to_string();
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    qid_vc::Oid4VpSessionTokens {
        state: state_token,
        nonce: session.nonce,
    }
}

fn vp_token(presentation: &str) -> String {
    serde_json::json!({ QUERY_ID: [presentation] }).to_string()
}

async fn post_response(app: Router, body: String, content_type: &str) -> axum::response::Response {
    app.oneshot(
        Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/verifier/response")
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await
    .unwrap()
}

async fn post_form(app: Router, pairs: &[(&str, &str)]) -> axum::response::Response {
    post_response(app, common::form_body(pairs), FORM).await
}

async fn response_json(
    response: axum::response::Response,
) -> (StatusCode, serde_json::Value, String) {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    (status, json, text)
}

fn valid_presentation(fixture: &Fixture, disclosed: &[&str], nonce: &str, kb_iat: u64) -> String {
    build_presentation(
        fixture,
        disclosed,
        CLIENT_ID,
        nonce,
        kb_iat,
        None,
        fixture.issued_at,
        fixture.expires_at,
    )
}

mod disclosure;
mod limits;
mod rejection;
mod session;
mod success;
