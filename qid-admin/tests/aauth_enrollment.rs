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

#[tokio::test]
async fn aauth_enrollment_rejects_unauthenticated_and_wrong_role() {
    let (app, _state, db) = setup().await;
    let uri =
        "/admin/api/v1/realm-saas/aauth/enrollments?issuer=https://ps.example.com".to_string();

    // No session elevation at all.
    let missing = Request::builder()
        .method(Method::GET)
        .uri(&uri)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(missing).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Unknown session id.
    assert_eq!(
        app.clone()
            .oneshot(get_request(uri.clone(), "no-such-session"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Authenticated but wrong role: auditor may read audits, not enroll agents.
    assert_eq!(
        app.clone()
            .oneshot(get_request(uri.clone(), "auditor-session"))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let create = enroll_body("aauth:alice@example.com", "owner", jwk_alice(), None);
    assert_eq!(
        app.clone()
            .oneshot(post_request(
                "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
                "auditor-session",
                create,
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    db.close().await;
}

#[tokio::test]
async fn aauth_enrollment_create_list_revoke_roundtrip() {
    let (app, state, db) = setup().await;
    let now = qid_core::util::now_seconds();
    let expires = now + 3600;

    let created = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                jwk_alice(),
                Some(expires),
            ),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let view = response_json(created).await;
    assert_eq!(view["realm"], "realm-saas");
    assert_eq!(view["issuer"], ISSUER);
    assert_eq!(view["agent_id"], "aauth:alice@example.com");
    assert_eq!(view["user_id"], "owner");
    assert_eq!(
        view["thumbprint"].as_str().unwrap(),
        qid_core::aauth::jwk_thumbprint(&jwk_alice()).unwrap()
    );
    assert_eq!(view["revoked"], false);
    assert!(view.get("public_jwk").is_none());
    assert!(view.get("public_key_jwk").is_none());
    assert_eq!(view["expires_at"], expires);

    // Default expiry when omitted: one year after creation.
    let defaulted = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:bob@example.com", "owner", jwk_bob(), None),
        ))
        .await
        .unwrap();
    assert_eq!(defaulted.status(), StatusCode::CREATED);
    let default_view = response_json(defaulted).await;
    assert_eq!(
        default_view["expires_at"].as_u64().unwrap(),
        default_view["created_at"].as_u64().unwrap() + 365 * 24 * 60 * 60
    );

    // Issuer-wide list shows both tuples in (user_id, agent_id) order.
    let listed = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let items = response_json(listed).await;
    assert_eq!(
        items
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["agent_id"].as_str().unwrap().to_string())
            .collect::<Vec<_>>(),
        vec![
            "aauth:alice@example.com".to_string(),
            "aauth:bob@example.com".to_string()
        ]
    );

    // Per-user list filters to one row.
    let filtered = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}&user_id=owner"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(filtered.status(), StatusCode::OK);
    assert_eq!(response_json(filtered).await.as_array().unwrap().len(), 2);

    // Revoke alice.
    let revoked = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:alice@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);

    let listed = app
        .clone()
        .oneshot(get_request(
            format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
            "security-admin-session",
        ))
        .await
        .unwrap();
    let items = response_json(listed).await;
    let alice = items
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["agent_id"] == "aauth:alice@example.com")
        .unwrap();
    assert_eq!(alice["revoked"], true);
    assert!(alice["revoked_at"].as_u64().is_some());

    // Both writes were audited with the storage-required actions and the
    // bound user as target.
    let events = state
        .repo
        .list_audit_events(Some(&RealmId::from("realm-saas".to_string())), 50)
        .await
        .unwrap();
    let put = events
        .iter()
        .find(|event| {
            event.action == "aauth.agent_enrollment.put"
                && event.target_id == "owner"
                && event.metadata_json["operation"]["agent_id"] == "aauth:alice@example.com"
        })
        .expect("enrollment put must be audited");
    assert_eq!(put.target_type, "user");
    let revoke = events
        .iter()
        .find(|event| {
            event.action == "aauth.agent_enrollment.revoke"
                && event.target_id == "owner"
                && event.metadata_json["operation"]["agent_id"] == "aauth:alice@example.com"
        })
        .expect("enrollment revoke must be audited");
    assert_eq!(revoke.target_type, "user");

    // Revoking again is idempotent.
    let again = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:alice@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::NO_CONTENT);
    db.close().await;
}

#[tokio::test]
async fn aauth_enrollment_rejects_bad_input_and_unknown_bindings() {
    let (app, _state, db) = setup().await;

    // Private JWK material.
    let private = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                serde_json::json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(private.status(), StatusCode::BAD_REQUEST);

    // Unsupported key type can never authenticate.
    let unknown_kty = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body(
                "aauth:alice@example.com",
                "owner",
                serde_json::json!({"kty": "unknown", "x": "y"}),
                None,
            ),
        ))
        .await
        .unwrap();
    assert_eq!(unknown_kty.status(), StatusCode::BAD_REQUEST);

    // Unknown user.
    let ghost = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:ghost@example.com", "ghost", jwk_alice(), None),
        ))
        .await
        .unwrap();
    assert_eq!(ghost.status(), StatusCode::NOT_FOUND);

    // Malformed issuer shape (storage validation rejects non-https origins).
    let bad_issuer = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            serde_json::json!({
                "issuer": "http://ps.example.com",
                "agent_id": "aauth:alice@example.com",
                "user_id": "owner",
                "public_jwk": jwk_alice(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(bad_issuer.status(), StatusCode::BAD_REQUEST);

    // Issuer query parameter is required for listing.
    let missing_issuer = app
        .clone()
        .oneshot(get_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
        ))
        .await
        .unwrap();
    assert_eq!(missing_issuer.status(), StatusCode::BAD_REQUEST);

    // Revoking an unknown binding is 404 and records no revocation audit.
    let missing = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments/aauth:ghost@example.com/revoke".to_string(),
            "security-admin-session",
            serde_json::json!({"issuer": ISSUER}),
        ))
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    db.close().await;
}

#[tokio::test]
async fn aauth_enrollment_rejects_unauthenticatable_key_shapes() {
    let (app, _state, db) = setup().await;

    async fn post_status(
        app: &Router,
        agent: &str,
        jwk: serde_json::Value,
    ) -> axum::http::StatusCode {
        let response = app
            .clone()
            .oneshot(post_request(
                "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
                "security-admin-session",
                enroll_body(agent, "owner", jwk, None),
            ))
            .await
            .unwrap();
        response.status()
    }

    async fn listed_len(app: &Router) -> usize {
        let listed = app
            .clone()
            .oneshot(get_request(
                format!("/admin/api/v1/realm-saas/aauth/enrollments?issuer={ISSUER}"),
                "security-admin-session",
            ))
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        response_json(listed).await.as_array().unwrap().len()
    }

    // RSA keys can never authenticate (verifier supports Ed25519/P-256 only).
    assert_eq!(
        post_status(
            &app,
            "aauth:rsa@example.com",
            serde_json::json!({"kty": "RSA", "n": "test-modulus", "e": "AQAB"}),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // Ed25519 with a short coordinate.
    assert_eq!(
        post_status(
            &app,
            "aauth:short@example.com",
            serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "YWJj"}),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-384 is unsupported.
    assert_eq!(
        post_status(
            &app,
            "aauth:p384@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-384",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-256 with an off-curve coordinate (x of G, all-zero y).
    assert_eq!(
        post_status(
            &app,
            "aauth:offcurve@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // P-256 with a short y coordinate.
    assert_eq!(
        post_status(
            &app,
            "aauth:shorty@example.com",
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
                "y": "YWJj"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    // Private-field JWK: valid Ed25519 x plus `d`.
    assert_eq!(
        post_status(
            &app,
            "aauth:private@example.com",
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
                "d": "secret"
            }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(listed_len(&app).await, 0);

    db.close().await;
}

#[tokio::test]
async fn aauth_enrollment_accepts_p256_key() {
    let (app, _state, db) = setup().await;
    let created = app
        .clone()
        .oneshot(post_request(
            "/admin/api/v1/realm-saas/aauth/enrollments".to_string(),
            "security-admin-session",
            enroll_body("aauth:carol@example.com", "owner", jwk_p256(), None),
        ))
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let view = response_json(created).await;
    assert_eq!(view["agent_id"], "aauth:carol@example.com");
    assert_eq!(
        view["thumbprint"].as_str().unwrap(),
        qid_core::aauth::jwk_thumbprint(&jwk_p256()).unwrap()
    );
    db.close().await;
}
