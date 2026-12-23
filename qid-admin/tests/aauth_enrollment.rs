#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    models::{Admin, AdminElevation, Session, User},
    state::SharedState,
    tenant::{RealmId, TenantId},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
#[path = "support/sqlite_fixture.rs"]
#[allow(dead_code)]
mod sqlite_fixture;
use sqlite_fixture::{SqliteTestFixture, TestDatabase};
use std::sync::Arc;
use tower::ServiceExt;

static DATABASES: SqliteTestFixture = SqliteTestFixture::new("admin_aauth_enroll");

const ISSUER: &str = "https://ps.example.com";

fn jwk_alice() -> serde_json::Value {
    // RFC 8032 test-vector public key (fixed seed, deterministic).
    serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})
}

fn jwk_bob() -> serde_json::Value {
    // Second fixed Ed25519 public key: verifying key for seed `[42; 32]`
    // (deterministic, no randomness in the fixture).
    serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE"})
}

fn jwk_p256() -> serde_json::Value {
    // P-256 base point (deterministic, on-curve).
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
        "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
    })
}

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>, TestDatabase) {
    let db = DATABASES.repository().await;
    let repo = Arc::new(db.repo().clone());
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo,
            signer,
            serde_json::json!({}),
        )
        .unwrap(),
    );
    seed(&state).await;
    let app = qid_admin::admin_routes(&state.paths).with_state(state.clone());
    (app, state, db)
}

async fn seed(state: &SharedState<SqlRepository>) {
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-saas"),
            &RealmId::from("realm-saas"),
            "https://login.customer.example.com",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-saas"),
            &RealmId::from("admin-origin"),
            "https://id.example.com/admin-origin",
            None,
        )
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    for (subject, roles, session_id, admin_id) in [
        (
            "security-admin@example.com",
            vec!["security.admin".to_string()],
            "security-admin-session",
            "admin-security",
        ),
        (
            "auditor@example.com",
            vec!["auditor".to_string()],
            "auditor-session",
            "admin-auditor",
        ),
    ] {
        state
            .repo
            .create_user(&User {
                id: subject.into(),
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
                id: format!("source-{session_id}"),
                realm_id: "admin-origin".into(),
                user_id: subject.into(),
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
                id: admin_id.into(),
                tenant_id: "tenant-saas".into(),
                subject: subject.into(),
                roles,
                created_at: now,
            })
            .await
            .unwrap();
        state
            .repo
            .store_admin_elevation(&AdminElevation {
                id: session_id.into(),
                tenant_id: "tenant-saas".into(),
                admin_id: admin_id.into(),
                source_session_id: Some(format!("source-{session_id}")),
                acr: Some("phr".into()),
                amr: vec!["webauthn".into()],
                elevation_expires_at: now + 120,
                created_at: now,
            })
            .await
            .unwrap();
    }
    state
        .repo
        .create_user(&User {
            id: "owner".into(),
            realm_id: "realm-saas".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
}

fn get_request(uri: String, session: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-qid-admin-session-id", session)
        .body(Body::empty())
        .unwrap()
}

fn post_request(uri: String, session: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "ticket-123")
        .header("x-qid-admin-session-id", session)
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn enroll_body(
    agent: &str,
    user: &str,
    jwk: serde_json::Value,
    expires: Option<u64>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "issuer": ISSUER,
        "agent_id": agent,
        "user_id": user,
        "public_jwk": jwk,
    });
    if let Some(expires) = expires {
        body["expires_at"] = expires.into();
    }
    body
}

#[path = "aauth_enrollment/authz.rs"]
mod authz;

#[path = "aauth_enrollment/lifecycle.rs"]
mod lifecycle;

#[path = "aauth_enrollment/input.rs"]
mod input;

#[path = "aauth_enrollment/keys.rs"]
mod keys;
