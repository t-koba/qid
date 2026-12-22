#![cfg(test)]

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{
    config::{SamlProtocolConfig, SamlServiceProviderConfig},
    models::{
        Admin, AdminApproval, AdminElevation, AuditEvent, Client, ClientType, CustomDomain,
        PolicyBundle, ServiceAccount, Session, User, default_client_jwks,
        default_token_endpoint_auth_method,
    },
    state::SharedState,
    tenant::{RealmId, TenantId},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{SqlRepository, prelude::*};
#[path = "../support/sqlite_fixture.rs"]
#[allow(dead_code)]
mod sqlite_fixture;
use sqlite_fixture::{SqliteTestFixture, TestDatabase};
use std::sync::Arc;
use tower::ServiceExt;

static DATABASES: SqliteTestFixture = SqliteTestFixture::new("admin_saas");

async fn setup() -> (Router, Arc<SharedState<SqlRepository>>, TestDatabase) {
    setup_with_config(test_helpers::test_config()).await
}

async fn setup_with_config(
    config: qid_core::config::QidConfig,
) -> (Router, Arc<SharedState<SqlRepository>>, TestDatabase) {
    setup_with_config_and_admins(config, &[]).await
}

async fn setup_with_admins(
    additional_admins: &[&str],
) -> (Router, Arc<SharedState<SqlRepository>>, TestDatabase) {
    setup_with_config_and_admins(test_helpers::test_config(), additional_admins).await
}

async fn setup_with_config_and_admins(
    config: qid_core::config::QidConfig,
    additional_admins: &[&str],
) -> (Router, Arc<SharedState<SqlRepository>>, TestDatabase) {
    let db = DATABASES.repository().await;
    let repo = Arc::new(db.repo().clone());
    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    seed_base_admin(&state, additional_admins).await;
    let app = qid_admin::admin_routes(&state.paths).with_state(state.clone());
    (app, state, db)
}

async fn seed_saas_realm_client(state: &SharedState<SqlRepository>) {
    state
        .repo
        .create_realm(
            &TenantId::from("tenant-saas"),
            &RealmId::from("realm-saas"),
            "https://login.customer.example.com",
            Some("SaaS tenant realm"),
        )
        .await
        .expect("create SaaS realm failed");
    state
        .repo
        .create_client(&Client {
            id: "client-saas".to_string(),
            realm_id: "realm-saas".to_string(),
            client_id: "crm-client".to_string(),
            client_type: ClientType::Confidential,
            token_endpoint_auth_method: default_token_endpoint_auth_method(),
            client_secret_hash: Some("hash".to_string()),
            mtls_certificate_thumbprints: Vec::new(),
            jwks: default_client_jwks(),
            redirect_uris: vec!["https://crm.example.com/callback".to_string()],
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
        .expect("create SaaS client failed");
}

fn json_request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "ticket-123")
        .header("x-qid-admin-actor", "admin@example.com")
        .header("x-qid-admin-roles", "tenant.owner")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "admin-session-1")
        .body(Body::from(body))
        .unwrap()
}

fn approval_json_request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "ticket-123")
        .header("x-qid-admin-actor", "admin@example.com")
        .header("x-qid-admin-roles", "tenant.owner")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "admin-session-1")
        .header("x-qid-admin-approval-id", "approval-123")
        .header("x-qid-admin-approver", "approver@example.com")
        .header(
            "x-qid-admin-approved-at",
            (qid_core::util::now_seconds() - 30).to_string(),
        )
        .body(Body::from(body))
        .unwrap()
}

fn admin_get_request(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-qid-admin-actor", "admin@example.com")
        .header("x-qid-admin-roles", "tenant.owner")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "admin-session-1")
        .body(Body::empty())
        .unwrap()
}

fn platform_admin_get_request(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-qid-admin-actor", "admin@example.com")
        .header("x-qid-admin-roles", "platform.admin")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "admin-session-1")
        .body(Body::empty())
        .unwrap()
}

fn security_admin_json_request(method: Method, uri: &str, body: String) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "security-ticket-123")
        .header("x-qid-admin-actor", "security-admin@example.com")
        .header("x-qid-admin-roles", "security.admin")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "security-admin-session-1")
        .body(Body::from(body))
        .unwrap()
}

fn breakglass_request(method: Method, uri: &str, body: &'static str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("Content-Type", "application/json")
        .header("x-qid-admin-reason", "emergency-session-containment")
        .header("x-qid-admin-actor", "breakglass@example.com")
        .header("x-qid-admin-roles", "breakglass")
        .header("x-qid-admin-acr", "phr")
        .header("x-qid-admin-amr", "webauthn")
        .header(
            "x-qid-admin-elevation-expires-at",
            (qid_core::util::now_seconds() + 60).to_string(),
        )
        .header("x-qid-admin-session-id", "breakglass-admin-session")
        .body(Body::from(body))
        .unwrap()
}

async fn seed_source_session(repo: &SqlRepository, realm: &str, subject: &str, id: &str) {
    let now = qid_core::util::now_seconds();
    repo.create_user(&User {
        id: subject.into(),
        realm_id: realm.into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: id.into(),
        realm_id: realm.into(),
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
}

async fn seed_elevated_admin(
    state: &SharedState<SqlRepository>,
    admin_id: &str,
    tenant_id: &str,
    subject: &str,
    role: &str,
    session_id: &str,
    source_realm: &str,
) {
    let now = qid_core::util::now_seconds();
    state
        .repo
        .upsert_admin(&Admin {
            id: admin_id.to_string(),
            tenant_id: tenant_id.to_string(),
            subject: subject.to_string(),
            roles: vec![role.to_string()],
            created_at: now,
        })
        .await
        .unwrap();
    let source_session_id = format!("source-{session_id}");
    seed_source_session(&state.repo, source_realm, subject, &source_session_id).await;
    state
        .repo
        .store_admin_elevation(&AdminElevation {
            id: session_id.to_string(),
            tenant_id: tenant_id.to_string(),
            admin_id: admin_id.to_string(),
            source_session_id: Some(source_session_id),
            acr: Some("phr".to_string()),
            amr: vec!["webauthn".to_string()],
            elevation_expires_at: now + 120,
            created_at: now,
        })
        .await
        .unwrap();
}

async fn seed_other_tenant_admin(state: &SharedState<SqlRepository>) {
    state
        .repo
        .create_realm(
            &"tenant-other".into(),
            &"admin-other-realm".into(),
            "https://id.example.com/admin-other",
            None,
        )
        .await
        .unwrap();
    seed_elevated_admin(
        state,
        "admin-tenant-other",
        "tenant-other",
        "other-admin@example.com",
        "tenant.owner",
        "other-admin-session",
        "admin-other-realm",
    )
    .await;
}

async fn seed_base_admin(state: &SharedState<SqlRepository>, additional_admins: &[&str]) {
    state
        .repo
        .create_realm(
            &"tenant-saas".into(),
            &"admin-origin".into(),
            "https://id.example.com/admin-origin",
            None,
        )
        .await
        .unwrap();
    let now = qid_core::util::now_seconds();
    let mut admin_map = std::collections::HashMap::new();
    for (subject, roles, session_id, acr, amr) in [
        (
            "admin@example.com",
            vec!["tenant.owner".to_string(), "platform.admin".to_string()],
            "admin-session-1",
            Some("phr"),
            vec!["webauthn".to_string()],
        ),
        (
            "security-admin@example.com",
            vec!["security.admin".to_string()],
            "security-admin-session-1",
            Some("phr"),
            vec!["webauthn".to_string()],
        ),
        (
            "breakglass@example.com",
            vec!["breakglass".to_string()],
            "breakglass-admin-session",
            Some("phr"),
            vec!["webauthn".to_string()],
        ),
        (
            "approver@example.com",
            vec!["tenant.owner".to_string()],
            "approver-session",
            Some("phr"),
            vec!["webauthn".to_string()],
        ),
    ] {
        if subject != "admin@example.com" && !additional_admins.contains(&subject) {
            continue;
        }
        let admin = Admin {
            id: format!("admin-{subject}"),
            tenant_id: "tenant-saas".to_string(),
            subject: subject.to_string(),
            roles,
            created_at: now,
        };
        state.repo.upsert_admin(&admin).await.unwrap();
        admin_map.insert(subject.to_string(), admin.id.clone());
        let source_id = format!("source-{session_id}");
        seed_source_session(&state.repo, "admin-origin", subject, &source_id).await;
        let elevation = AdminElevation {
            id: session_id.to_string(),
            tenant_id: "tenant-saas".to_string(),
            admin_id: admin.id.clone(),
            source_session_id: Some(source_id),
            acr: acr.map(ToString::to_string),
            amr,
            elevation_expires_at: now + 120,
            created_at: now,
        };
        state.repo.store_admin_elevation(&elevation).await.unwrap();
    }

    // Pre-seed approval record for tests that use approval_json_request.
    if let (Some(target_id), Some(approver_id)) = (
        admin_map.get("admin@example.com"),
        admin_map.get("approver@example.com"),
    ) {
        state
            .repo
            .store_admin_approval(&AdminApproval {
                id: "approval-123".to_string(),
                tenant_id: "tenant-saas".to_string(),
                approver_admin_id: approver_id.clone(),
                target_admin_id: target_id.clone(),
                reason: None,
                approved_at: now - 30,
                expires_at: now + 90,
                consumed: false,
            })
            .await
            .unwrap();
    }
}

async fn response_json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

mod breakglass;
mod realm_bound;
mod saas;
mod security_admin;
