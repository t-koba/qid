#![cfg(test)]

#[path = "../common/mod.rs"]
mod common;
use common::{sql_repo, with_cookie};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    config::{Argon2idCostConfig, QidConfig},
    models::{PasswordResetToken, User},
    state::SharedState,
    tenant::RealmId,
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use tower::ServiceExt;

async fn setup() -> (axum::Router, Arc<SharedState<SqlRepository>>) {
    setup_with_realms(&[]).await
}

async fn setup_with_realms(
    extra_realms: &[&str],
) -> (axum::Router, Arc<SharedState<SqlRepository>>) {
    setup_with_config(test_helpers::test_config(), extra_realms).await
}

async fn setup_with_config(
    config: QidConfig,
    extra_realms: &[&str],
) -> (axum::Router, Arc<SharedState<SqlRepository>>) {
    setup_with_transport(config, extra_realms, None).await
}

async fn setup_with_transport(
    mut config: QidConfig,
    extra_realms: &[&str],
    transport: Option<Arc<dyn qid_core::notification::NotificationTransport>>,
) -> (axum::Router, Arc<SharedState<SqlRepository>>) {
    for realm in extra_realms {
        let mut realm_config = config.realms[0].clone();
        realm_config.id = (*realm).to_string();
        realm_config.issuer = format!("https://id.example.com/{realm}");
        config.realms.push(realm_config);
    }
    let repo = Arc::new(sql_repo("qid_test_resource_ciam").await);
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-ciam".to_string(),
        realm_id: "test".to_string(),
        email: Some("ciam@example.com".to_string()),
        email_verified: false,
        display_name: Some("CIAM User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    for realm in extra_realms {
        repo.create_realm(
            &"tenant-1".into(),
            &(*realm).into(),
            &format!("https://id.example.com/{realm}"),
            None,
        )
        .await
        .unwrap();
    }
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let contexts = qid_crypto::resolve_password_contexts(&config).unwrap();
    let mut state = SharedState::new(config, repo, signer, serde_json::json!({})).unwrap();
    state.password_credentials = contexts;
    state.notification_transport = transport;
    let state = Arc::new(state);
    let app = qid_resource::resource_routes(&state.paths).with_state(state.clone());
    (app, state)
}

fn password_reset_issue_body(user_id: &str) -> serde_json::Value {
    serde_json::json!({
        "user_id": user_id,
        "device_id": "device-1"
    })
}

async fn post_password_reset_issue(
    app: &axum::Router,
    realm: &str,
    user_id: &str,
) -> axum::response::Response {
    let body = password_reset_issue_body(user_id).to_string();
    post(
        app,
        &format!("/api/v1/{realm}/ciam/password-reset/issue"),
        None,
        &body,
    )
    .await
}

async fn add_session(state: &Arc<SharedState<SqlRepository>>, user_id: &str) -> String {
    add_session_in_realm(state, "test", user_id).await
}

async fn add_session_in_realm(
    state: &Arc<SharedState<SqlRepository>>,
    realm: &str,
    user_id: &str,
) -> String {
    let cookie_name = &state.plan.realm(realm).unwrap().browser_session.cookie_name;
    let now = qid_core::util::now_seconds();
    let session = qid_core::models::Session {
        id: format!("ciam-session-{user_id}"),
        realm_id: realm.to_string(),
        user_id: user_id.to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        absolute_expires_at: now + 3600,
        idle_expires_at: now + 900,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    state.repo.create_session(&session).await.unwrap();
    format!("{}={}", cookie_name, session.id)
}

async fn json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn send(
    app: &axum::Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
) -> axum::response::Response {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request.header("Content-Type", "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header("Cookie", cookie);
    }
    app.clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn post(
    app: &axum::Router,
    path: &str,
    cookie: Option<&str>,
    body: &str,
) -> axum::response::Response {
    send(app, Method::POST, path, cookie, Some(body)).await
}

async fn get(app: &axum::Router, path: &str, cookie: &str) -> axum::response::Response {
    send(app, Method::GET, path, Some(cookie), None).await
}

fn consent_grant(id: &str, user_id: &str, client_id: &str, granted_claims: &[&str]) -> String {
    serde_json::json!({
        "id": id,
        "realm_id": "ignored",
        "user_id": user_id,
        "client_id": client_id,
        "granted_claims": granted_claims,
        "terms_version": "2026-06",
        "granted_at_epoch_seconds": qid_core::util::now_seconds(),
        "revoked": false
    })
    .to_string()
}

fn consent_evaluate(
    user_id: &str,
    client_id: &str,
    requested_claims: &[&str],
    sensitive_claims: &[&str],
) -> String {
    serde_json::json!({
        "user_id": user_id,
        "client_id": client_id,
        "requested_claims": requested_claims,
        "granted_claims": [],
        "sensitive_claims": sensitive_claims
    })
    .to_string()
}

mod budget;
mod ciam;
mod consent;
mod reset;
mod verification;

#[tokio::test]
async fn ciam_consent_evaluate_ignores_recycled_registration_grants() {
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&test_helpers::sample_cross_realm_client(
            "ciam-id-a",
            "test",
            "client-reuse",
        ))
        .await
        .unwrap();
    let cookie = add_session(&state, "user-ciam").await;
    let grant = consent_grant("consent-reuse-1", "user-ciam", "client-reuse", &["email"]);
    let response = send(
        &app,
        Method::POST,
        "/api/v1/test/ciam/consent/grants",
        Some(&cookie),
        Some(&grant),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CREATED);

    let body = consent_evaluate("user-ciam", "client-reuse", &["sub", "email"], &["email"]);
    // Control: the creating registration's grant counts.
    let evaluated = json(
        send(
            &app,
            Method::POST,
            "/api/v1/test/ciam/consent/evaluate",
            Some(&cookie),
            Some(&body),
        )
        .await,
    )
    .await;
    assert_eq!(
        evaluated["evaluation"]["released_claims"],
        serde_json::json!(["email", "sub"])
    );

    // Deletion plus public-ID reuse starts without consent: the surviving
    // grant names the deleted registration and must not count.
    state
        .repo
        .delete_client(&RealmId("test".to_string()), "ciam-id-a")
        .await
        .unwrap();
    state
        .repo
        .create_client(&test_helpers::sample_cross_realm_client(
            "ciam-id-b",
            "test",
            "client-reuse",
        ))
        .await
        .unwrap();
    let reevaluated = json(
        send(
            &app,
            Method::POST,
            "/api/v1/test/ciam/consent/evaluate",
            Some(&cookie),
            Some(&body),
        )
        .await,
    )
    .await;
    assert_eq!(
        reevaluated["evaluation"]["released_claims"],
        serde_json::json!(["sub"])
    );
    assert_eq!(
        reevaluated["evaluation"]["denied_claims"],
        serde_json::json!(["email"])
    );
}
