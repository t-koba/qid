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

use common::{
    Fixture, TestDb, VerifierApp, build_presentation, create_verifier_realms,
    post_verifier_request, verifier_app,
};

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
    create_verifier_realms(&repo).await;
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

    let VerifierApp {
        app,
        state,
        fixture,
    } = verifier_app(
        repo,
        common::VerifierLimits {
            session_ttl_seconds: ttl,
            ..Default::default()
        },
    )
    .await;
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
    let response = post_verifier_request(&app, token).await;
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
