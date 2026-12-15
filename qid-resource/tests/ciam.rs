#![cfg(test)]

mod common;
use common::sql_repo;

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
    app.clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/{realm}/ciam/password-reset/issue"))
                .header("Content-Type", "application/json")
                .body(Body::from(password_reset_issue_body(user_id).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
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

fn with_cookie(req: Request<Body>, cookie: &str) -> Request<Body> {
    let (parts, body) = req.into_parts();
    let mut parts = parts;
    parts
        .headers
        .insert(axum::http::header::COOKIE, cookie.parse().unwrap());
    Request::from_parts(parts, body)
}

async fn json(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn ciam_consent_grant_drives_evaluation_and_privacy_dashboard() {
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&test_helpers::sample_cross_realm_client(
            "ciam-id",
            "test",
            "client-ciam",
        ))
        .await
        .unwrap();
    let cookie = add_session(&state, "user-ciam").await;
    let grant_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/grants")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "id":"consent-route-1",
                    "realm_id":"ignored",
                    "user_id":"user-ciam",
                    "client_id":"client-ciam",
                    "granted_claims":["email"],
                    "terms_version":"2026-06",
                    "granted_at_epoch_seconds":1800000000,
                    "revoked":false
                }"#,
            ))
            .unwrap(),
        &cookie,
    );
    let grant_response = app.clone().oneshot(grant_request).await.unwrap();
    assert_eq!(grant_response.status(), StatusCode::CREATED);

    let evaluate_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/evaluate")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "user_id":"user-ciam",
                    "client_id":"client-ciam",
                    "requested_claims":["sub","email","phone"],
                    "granted_claims":[],
                    "sensitive_claims":["email","phone"]
                }"#,
            ))
            .unwrap(),
        &cookie,
    );
    let evaluate_response = app.clone().oneshot(evaluate_request).await.unwrap();
    assert_eq!(evaluate_response.status(), StatusCode::OK);
    let evaluated = json(evaluate_response).await;
    assert_eq!(
        evaluated["evaluation"]["released_claims"],
        serde_json::json!(["email", "sub"])
    );
    assert_eq!(
        evaluated["evaluation"]["denied_claims"],
        serde_json::json!(["phone"])
    );

    let dashboard_request = with_cookie(
        Request::builder()
            .method(Method::GET)
            .uri("/api/v1/test/ciam/privacy/user-ciam")
            .body(Body::empty())
            .unwrap(),
        &cookie,
    );
    let dashboard_response = app.clone().oneshot(dashboard_request).await.unwrap();
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    let dashboard = json(dashboard_response).await;
    assert_eq!(dashboard["consents"][0]["id"], "consent-route-1");
    assert_eq!(dashboard["identity_links"], serde_json::json!([]));
}

#[tokio::test]
async fn ciam_consent_grant_id_is_bound_to_owner() {
    let (app, state) = setup().await;
    state
        .repo
        .create_client(&test_helpers::sample_cross_realm_client(
            "ciam-id",
            "test",
            "client-ciam",
        ))
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "user-attacker".to_string(),
            realm_id: "test".to_string(),
            email: Some("attacker@example.com".to_string()),
            email_verified: false,
            display_name: Some("Attacker".to_string()),
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let victim_cookie = add_session(&state, "user-ciam").await;
    let attacker_cookie = add_session(&state, "user-attacker").await;

    let victim_grant = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/grants")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "id":"consent-owner-route",
                    "realm_id":"ignored",
                    "user_id":"user-ciam",
                    "client_id":"client-ciam",
                    "granted_claims":["email"],
                    "terms_version":"2026-06",
                    "granted_at_epoch_seconds":1800000000,
                    "revoked":false
                }"#,
            ))
            .unwrap(),
        &victim_cookie,
    );
    let victim_response = app.clone().oneshot(victim_grant).await.unwrap();
    assert_eq!(victim_response.status(), StatusCode::CREATED);

    let attacker_grant = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/grants")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "id":"consent-owner-route",
                    "realm_id":"ignored",
                    "user_id":"user-attacker",
                    "client_id":"client-ciam",
                    "granted_claims":["phone"],
                    "terms_version":"2026-06",
                    "granted_at_epoch_seconds":1800000000,
                    "revoked":false
                }"#,
            ))
            .unwrap(),
        &attacker_cookie,
    );
    let attacker_response = app.clone().oneshot(attacker_grant).await.unwrap();
    assert_eq!(attacker_response.status(), StatusCode::CONFLICT);

    let dashboard_request = with_cookie(
        Request::builder()
            .method(Method::GET)
            .uri("/api/v1/test/ciam/privacy/user-ciam")
            .body(Body::empty())
            .unwrap(),
        &victim_cookie,
    );
    let dashboard_response = app.clone().oneshot(dashboard_request).await.unwrap();
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    let dashboard = json(dashboard_response).await;
    assert_eq!(dashboard["consents"].as_array().map(Vec::len), Some(1));
    assert_eq!(dashboard["consents"][0]["id"], "consent-owner-route");
    assert_eq!(
        dashboard["consents"][0]["granted_claims"],
        serde_json::json!(["email"])
    );

    let evaluate_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/evaluate")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "user_id":"user-ciam",
                    "client_id":"client-ciam",
                    "requested_claims":["email","phone"],
                    "granted_claims":[],
                    "sensitive_claims":["email","phone"]
                }"#,
            ))
            .unwrap(),
        &victim_cookie,
    );
    let evaluate_response = app.clone().oneshot(evaluate_request).await.unwrap();
    assert_eq!(evaluate_response.status(), StatusCode::OK);
    let evaluated = json(evaluate_response).await;
    assert_eq!(
        evaluated["evaluation"]["released_claims"],
        serde_json::json!(["email"])
    );
    assert_eq!(
        evaluated["evaluation"]["denied_claims"],
        serde_json::json!(["phone"])
    );

    let attacker_dashboard = with_cookie(
        Request::builder()
            .method(Method::GET)
            .uri("/api/v1/test/ciam/privacy/user-attacker")
            .body(Body::empty())
            .unwrap(),
        &attacker_cookie,
    );
    let attacker_dashboard_response = app.oneshot(attacker_dashboard).await.unwrap();
    assert_eq!(attacker_dashboard_response.status(), StatusCode::OK);
    let attacker_view = json(attacker_dashboard_response).await;
    assert_eq!(attacker_view["consents"], serde_json::json!([]));
}

#[tokio::test]
async fn ciam_identity_link_id_cannot_be_reused_by_a_foreign_realm_user() {
    let (app, state) = setup().await;
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"victim-realm".into(),
            "https://victim.example.com",
            None,
        )
        .await
        .unwrap();
    state
        .repo
        .create_user(&User {
            id: "victim-user".to_string(),
            realm_id: "victim-realm".to_string(),
            email: Some("victim@example.com".to_string()),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    let victim = qid_core::models::CiamIdentityLink {
        id: "link-victim".to_string(),
        realm_id: "victim-realm".to_string(),
        user_id: "victim-user".to_string(),
        provider: "google".to_string(),
        external_subject: "victim-subject".to_string(),
        external_email: Some("victim@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Victim"}),
        linked_at_epoch_seconds: 1_800_000_000,
        verified: true,
    };
    state.repo.store_ciam_identity_link(&victim).await.unwrap();

    let cookie = add_session(&state, "user-ciam").await;
    let mut collision = victim.clone();
    collision.realm_id = "test".to_string();
    collision.user_id = "user-ciam".to_string();
    collision.external_email = Some("attacker@example.com".to_string());
    collision.profile_json = serde_json::json!({"name": "Attacker"});
    collision.verified = false;
    let request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/identity-links")
            .header("Content-Type", "application/json")
            .body(Body::from(serde_json::to_vec(&collision).unwrap()))
            .unwrap(),
        &cookie,
    );
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .repo
            .get_ciam_identity_link(&"victim-realm".into(), &victim.id)
            .await
            .unwrap(),
        Some(victim.clone())
    );
    assert_eq!(
        state
            .repo
            .list_ciam_identity_links(&"victim-realm".into(), "victim-user")
            .await
            .unwrap(),
        vec![victim]
    );
    assert!(
        state
            .repo
            .list_ciam_identity_links(&"test".into(), "user-ciam")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ciam_session_cannot_assert_external_identity_links() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    let realm = RealmId("test".to_string());
    let incumbent = qid_core::models::CiamIdentityLink {
        id: "trusted-link".to_string(),
        realm_id: realm.0.clone(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "trusted-subject".to_string(),
        external_email: None,
        profile_json: serde_json::json!({}),
        linked_at_epoch_seconds: 1_800_000_400,
        verified: true,
    };
    state
        .repo
        .store_ciam_identity_link(&incumbent)
        .await
        .unwrap();
    let audits_before = serde_json::to_value(
        state
            .repo
            .list_audit_events(Some(&realm), 10)
            .await
            .unwrap(),
    )
    .unwrap();
    for verified in [true, false] {
        for id in ["new-link", "trusted-link"] {
            let mut submitted = incumbent.clone();
            submitted.id = id.to_string();
            submitted.verified = verified;
            submitted.profile_json = serde_json::json!({"name": "Untrusted update"});
            let request = || {
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/test/ciam/identity-links")
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_vec(&submitted).unwrap()))
                    .unwrap()
            };
            // Authentication must still run before the proof-required rejection.
            let unauthenticated = app.clone().oneshot(request()).await.unwrap();
            assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
            let response = app
                .clone()
                .oneshot(with_cookie(request(), &cookie))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                state
                    .repo
                    .list_ciam_identity_links(&realm, "user-ciam")
                    .await
                    .unwrap(),
                vec![incumbent.clone()]
            );
            assert_eq!(
                serde_json::to_value(
                    state
                        .repo
                        .list_audit_events(Some(&realm), 10)
                        .await
                        .unwrap()
                )
                .unwrap(),
                audits_before
            );
        }
    }
}

#[tokio::test]
async fn ciam_trusted_identity_links_are_listed_lookupable_and_deletions_audited() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    // Only a trusted provider-validated writer can establish this mapping.
    let link = qid_core::models::CiamIdentityLink {
        id: "link-route-1".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "google-subject-1".to_string(),
        external_email: Some("social@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Social User"}),
        linked_at_epoch_seconds: 1_800_000_400,
        verified: true,
    };
    state.repo.store_ciam_identity_link(&link).await.unwrap();

    let list_request = with_cookie(
        Request::builder()
            .method(Method::GET)
            .uri("/api/v1/test/ciam/users/user-ciam/identity-links")
            .body(Body::empty())
            .unwrap(),
        &cookie,
    );
    let list_response = app.clone().oneshot(list_request).await.unwrap();
    assert_eq!(list_response.status(), StatusCode::OK);
    let links = json(list_response).await;
    assert_eq!(links[0]["provider"], "google");

    let lookup_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/identity-links/lookup")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "provider":"google",
                    "external_subject":"google-subject-1"
                }"#,
            ))
            .unwrap(),
        &cookie,
    );
    let lookup_response = app.clone().oneshot(lookup_request).await.unwrap();
    assert_eq!(lookup_response.status(), StatusCode::OK);
    let lookup = json(lookup_response).await;
    assert_eq!(lookup["id"], "link-route-1");

    let dashboard_request = with_cookie(
        Request::builder()
            .method(Method::GET)
            .uri("/api/v1/test/ciam/privacy/user-ciam")
            .body(Body::empty())
            .unwrap(),
        &cookie,
    );
    let dashboard_response = app.clone().oneshot(dashboard_request).await.unwrap();
    assert_eq!(dashboard_response.status(), StatusCode::OK);
    let dashboard = json(dashboard_response).await;
    assert_eq!(dashboard["identity_links"][0]["id"], "link-route-1");

    let delete_request = with_cookie(
        Request::builder()
            .method(Method::DELETE)
            .uri("/api/v1/test/ciam/identity-links/link-route-1")
            .body(Body::empty())
            .unwrap(),
        &cookie,
    );
    let delete_response = app.oneshot(delete_request).await.unwrap();
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    let realm_id = RealmId("test".to_string());
    let audits = state
        .repo
        .list_audit_events(Some(&realm_id), 10)
        .await
        .unwrap();
    let actions = audits
        .iter()
        .map(|event| event.action.as_str())
        .collect::<Vec<_>>();
    assert!(!actions.contains(&"ciam.identity_link.create"));
    assert!(actions.contains(&"ciam.identity_link.delete"));
    assert!(
        audits
            .iter()
            .all(|event| event.metadata_json.get("external_subject").is_none())
    );
}

#[tokio::test]
async fn ciam_password_reset_issue_is_generic_and_delivery_is_nonblocking() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    delivery.block.store(true, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0].authentication.password_reset.ttl_seconds = 73;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let before = qid_core::util::now_seconds();

    let started = delivery.started.notified();
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response_body = json(response).await;
    assert_eq!(
        response_body,
        serde_json::json!({
            "message": "If the account is eligible, password reset instructions may be sent."
        })
    );
    for field in [
        "id",
        "user_id",
        "email",
        "delivery_ref",
        "delivery_secret",
        "token",
    ] {
        assert!(response_body.get(field).is_none());
    }

    tokio::time::timeout(std::time::Duration::from_secs(2), started)
        .await
        .expect("background delivery did not start");
    let request = delivery.requests.lock().unwrap()[0].clone();
    assert_eq!(
        request.channel,
        qid_core::notification::NotificationChannel::Email
    );
    assert_eq!(request.recipient, "ciam@example.com");
    assert_eq!(
        request.provider,
        "https://delivery.example.com/private-adapter"
    );
    let payload: serde_json::Value = serde_json::from_str(&request.body).unwrap();
    let token_id = payload["token_id"].as_str().unwrap();
    let secret = payload["token"].as_str().unwrap();
    assert_eq!(secret.len(), 43);
    assert_eq!(payload["device_id"], "device-1");
    assert_eq!(payload["now_epoch_seconds"], 0);
    assert_eq!(payload["realm"], "test");

    let record = state
        .repo
        .get_password_reset_token(token_id)
        .await
        .unwrap()
        .expect("the challenge is persisted before delivery");
    assert_eq!(record.realm_id, "test");
    assert_eq!(record.user_id, "user-ciam");
    assert_eq!(record.device_id.as_deref(), Some("device-1"));
    assert_eq!(record.risk_json, serde_json::json!({}));
    assert_eq!(record.token_hash, qid_core::util::sha256_base64url(secret));
    assert_eq!(
        record.expires_at_epoch_seconds - record.created_at_epoch_seconds,
        73
    );
    assert!((before..=qid_core::util::now_seconds()).contains(&record.created_at_epoch_seconds));
    assert_eq!(record.consumed_at_epoch_seconds, None);

    let debug = format!("{request:?}");
    let response_text = response_body.to_string();
    for secret in [
        secret,
        request.recipient.as_str(),
        request.provider.as_str(),
    ] {
        assert!(
            !debug.contains(secret),
            "notification debug leaked delivery data"
        );
        assert!(
            !response_text.contains(secret),
            "reset response leaked delivery data"
        );
    }
    assert!(!response_text.contains(&request.body));

    let user = state
        .repo
        .get_user_by_id_in_realm(&RealmId::from("test"), "user-ciam")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !user.email_verified,
        "a reset must not verify the email address"
    );

    delivery.release.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let audits = state
                .repo
                .list_audit_events(Some(&RealmId::from("test")), 10)
                .await
                .unwrap();
            if let Some(event) = audits
                .iter()
                .find(|event| event.action == "ciam.password_reset.delivery_accepted")
            {
                let audit = serde_json::to_string(event).unwrap();
                assert!(!audit.contains(secret));
                assert!(!audit.contains(&request.recipient));
                assert!(!audit.contains(&request.provider));
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("accepted delivery was not recorded");
}

#[tokio::test]
async fn ciam_password_reset_issue_is_generic_for_unknown_ineligible_and_unconfigured_accounts() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let (app, state) =
        setup_with_transport(verification_config(), &["other"], Some(delivery.clone())).await;

    let unknown = post_password_reset_issue(&app, "test", "unknown-user").await;
    assert_eq!(unknown.status(), StatusCode::ACCEPTED);
    let unknown_body = json(unknown).await;

    let mut user = state
        .repo
        .get_user_by_id_in_realm(&RealmId::from("test"), "user-ciam")
        .await
        .unwrap()
        .unwrap();
    user.email = None;
    state.repo.update_user(&user, None).await.unwrap();
    let ineligible = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(ineligible.status(), StatusCode::ACCEPTED);
    assert_eq!(json(ineligible).await, unknown_body);

    // A user ID present in another realm is not eligible in this realm.
    let foreign = post_password_reset_issue(&app, "other", "user-ciam").await;
    assert_eq!(foreign.status(), StatusCode::ACCEPTED);
    assert_eq!(json(foreign).await, unknown_body);
    assert!(delivery.requests.lock().unwrap().is_empty());

    let (unconfigured, unconfigured_state) = setup().await;
    let response = post_password_reset_issue(&unconfigured, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(json(response).await, unknown_body);
    assert!(
        unconfigured_state
            .repo
            .list_audit_events(Some(&RealmId::from("test")), 10)
            .await
            .unwrap()
            .is_empty()
    );

    for (field, value) in [
        ("now_epoch_seconds", serde_json::json!(1)),
        ("ttl_seconds", serde_json::json!(1800)),
        ("risk", serde_json::json!({"score": 0})),
        ("created_at_epoch_seconds", serde_json::json!(1)),
        ("expires_at_epoch_seconds", serde_json::json!(u64::MAX)),
        ("max_issuances_per_window", serde_json::json!(100)),
    ] {
        let mut body = password_reset_issue_body("user-ciam");
        body[field] = value;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/test/ciam/password-reset/issue")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
    }
}

#[tokio::test]
async fn ciam_password_reset_delivery_failures_do_not_expose_secrets() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(0, Ordering::Relaxed);
    let (app, state) =
        setup_with_transport(verification_config(), &[], Some(delivery.clone())).await;
    let started = delivery.started.notified();
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let response_body = json(response).await;
    assert_eq!(
        response_body,
        serde_json::json!({
            "message": "If the account is eligible, password reset instructions may be sent."
        })
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), started)
        .await
        .expect("background delivery did not start");
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        delivery.finished.notified(),
    )
    .await
    .expect("mock delivery did not finish");

    let request = delivery.requests.lock().unwrap()[0].clone();
    let payload: serde_json::Value = serde_json::from_str(&request.body).unwrap();
    let secret = payload["token"].as_str().unwrap();
    let debug = format!("{request:?}");
    let output = response_body.to_string();
    for private in [
        secret,
        request.recipient.as_str(),
        request.provider.as_str(),
        "untrusted adapter error",
    ] {
        assert!(
            !debug.contains(private),
            "notification debug exposed private data"
        );
        assert!(
            !output.contains(private),
            "reset response exposed private data"
        );
    }
    assert!(!output.contains(&request.body));
    assert!(
        state
            .repo
            .list_audit_events(Some(&RealmId::from("test")), 10)
            .await
            .unwrap()
            .is_empty(),
        "failed adapter delivery is not recorded as accepted"
    );
}

#[tokio::test]
async fn ciam_password_reset_validates_and_atomically_replaces_credentials() {
    // This flow covers reset semantics; a dedicated test verifies configured KDF cost.
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.password.argon2id = Argon2idCostConfig {
        memory_kib: 8,
        time_cost: 1,
        parallelism: 1,
    };
    assert_atomic_password_reset(config).await;
}

#[tokio::test]
async fn ciam_password_reset_uses_resolved_pepper_and_preserves_atomic_replacement() {
    let path = std::env::temp_dir().join(format!("qid-reset-pepper-{}", ulid::Ulid::new()));
    std::fs::write(&path, b"test-only-reset-pepper").unwrap();
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.password.argon2id = Argon2idCostConfig {
        memory_kib: 8,
        time_cost: 1,
        parallelism: 1,
    };
    config.realms[0].authentication.password.pepper =
        Some(qid_core::config::PasswordPepperConfig {
            active: "key1".into(),
            keys: [(
                "key1".into(),
                qid_core::config::PasswordSecretSource::File {
                    file: path.to_str().unwrap().into(),
                },
            )]
            .into(),
        });
    assert_atomic_password_reset(config).await;
    std::fs::remove_file(path).unwrap();
}

async fn assert_atomic_password_reset(config: QidConfig) {
    let peppered = config.realms[0].authentication.password.pepper.is_some();
    let (app, state) = setup_with_config(config, &["other"]).await;
    let now = qid_core::util::now_seconds();
    let expected_token = "known-valid-reset-token";
    let token = qid_core::models::PasswordResetToken {
        id: "reset-known".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-ciam".to_string(),
        token_hash: qid_core::util::sha256_base64url(expected_token),
        device_id: Some("device-1".to_string()),
        risk_json: serde_json::json!({"score":10}),
        expires_at_epoch_seconds: now + 900,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: now,
    };
    state
        .repo
        .store_password_reset_token(&token)
        .await
        .expect("seed password reset token failed");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/test/ciam/password-reset/consume")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{
                        "token_id":"reset-known",
                        "token":"wrong-reset-token",
                        "device_id":"device-1",
                        "new_password":"new-secure-password",
                        "now_epoch_seconds":1800000200
                    }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        state
            .repo
            .get_password_credential("user-ciam")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        state
            .repo
            .get_password_reset_token("reset-known")
            .await
            .unwrap()
            .unwrap()
            .consumed_at_epoch_seconds,
        None
    );

    for (realm, password, expected) in [
        ("other", "wrong-realm-password", StatusCode::BAD_REQUEST),
        ("test", "new-secure-password", StatusCode::OK),
        ("test", "replay-secure-password", StatusCode::BAD_REQUEST),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/{realm}/ciam/password-reset/consume"))
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "token_id": "reset-known", "token": expected_token,
                            "device_id": "device-1", "new_password": password,
                            "now_epoch_seconds": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        let credential = state
            .repo
            .get_password_credential("user-ciam")
            .await
            .unwrap();
        let token = state
            .repo
            .get_password_reset_token("reset-known")
            .await
            .unwrap()
            .unwrap();
        if realm == "other" {
            assert!(credential.is_none());
            assert!(token.consumed_at_epoch_seconds.is_none());
        } else {
            let credential = credential.unwrap();
            let owner = qid_crypto::realm_password_context(&state, "test").unwrap();
            assert_eq!(
                owner.verify("new-secure-password", &credential),
                (true, false)
            );
            assert_eq!(credential.hash.contains("keyid=a2V5MQ"), peppered);
            assert!(!credential.hash.contains("test-only-reset-pepper"));
            assert_eq!(credential.algorithm, qid_crypto::ARGON2ID_ALGORITHM);
            assert!(token.consumed_at_epoch_seconds.unwrap() >= now);
        }
    }
}

#[tokio::test]
async fn ciam_protection_evaluation_rate_limits_and_records_audit() {
    let (app, state) = setup().await;
    let cookie = add_session(&state, "user-ciam").await;
    let protection_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/protection/evaluate")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                "user_id":"user-ciam",
                "client_id":"client-ciam",
                "action":"login",
                "ip":"203.0.113.10",
                "asn":"64500",
                "device_id":"device-1",
                "user_agent":"test-agent",
                "known_bad_ip":false,
                "automation_signals":[],
                "recent_attempts":25,
                "failed_attempts":10,
                "window_seconds":300,
                "now_epoch_seconds":1800000300
            }"#,
            ))
            .unwrap(),
        &cookie,
    );

    let response = app.oneshot(protection_request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body["decision"]["outcome"], "rate_limit");
    assert_eq!(body["decision"]["retry_after_seconds"], 300);
    assert!(
        body["decision"]["rate_limit_key"]
            .as_str()
            .unwrap()
            .starts_with("ciam_rate_")
    );
    let realm_id = RealmId("test".to_string());
    let audits = state
        .repo
        .list_audit_events(Some(&realm_id), 10)
        .await
        .unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].action, "ciam.protection.evaluate");
    assert_eq!(audits[0].actor, "user-ciam");
    assert_eq!(audits[0].metadata_json["outcome"], "rate_limit");
}

#[tokio::test]
async fn ciam_progressive_profiles_keep_concatenation_collision_owners_independent() {
    let (app, state) = setup_with_realms(&["team_blue", "team"]).await;
    let owners = [("team_blue", "person"), ("team", "blue_person")];
    for (realm, user) in owners {
        state
            .repo
            .create_user(&User {
                id: user.to_string(),
                realm_id: realm.to_string(),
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
    // Exercise each route's profile creation path as well as same-owner updates.
    let cookies = [
        add_session_in_realm(&state, owners[0].0, owners[0].1).await,
        add_session_in_realm(&state, owners[1].0, owners[1].1).await,
    ];
    for create_action in ["profile/submit", "passwordless/migrate"] {
        for (realm, user) in owners {
            state
                .repo
                .delete_ciam_progressive_profile(&realm.into(), user)
                .await
                .unwrap();
        }
        for action in [create_action, "profile/submit", "passwordless/migrate"] {
            for ((realm, user), cookie) in owners.into_iter().zip(&cookies) {
                let response = app
                    .clone()
                    .oneshot(with_cookie(
                        Request::builder()
                            .method(Method::POST)
                            .uri(format!("/api/v1/{realm}/ciam/{action}"))
                            .header("Content-Type", "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "user_id": user,
                                    "profile": {"name": user},
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                        cookie,
                    ))
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{realm}/{action}");
            }
        }
        let first = state
            .repo
            .get_ciam_progressive_profile(&"team_blue".into(), "person")
            .await
            .unwrap()
            .unwrap();
        let second = state
            .repo
            .get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first.id, second.id);
        for (profile, (realm, user)) in [first, second].into_iter().zip(owners) {
            assert_eq!(profile.realm_id, realm);
            assert_eq!(profile.user_id, user);
            assert_eq!(profile.profile_json, serde_json::json!({"name": user}));
            assert!(profile.passwordless_migrated_at.is_some());
        }
    }
}

#[tokio::test]
async fn ciam_password_reset_creates_the_credential_with_the_realm_argon2id_cost() {
    // The realm states the cost the product hashes with, so the credential
    // a reset creates carries that cost rather than a library default.
    let mut config = test_helpers::test_config();
    config.realms[0].authentication.password.argon2id = Argon2idCostConfig {
        memory_kib: 32768,
        time_cost: 3,
        parallelism: 1,
    };
    let (app, state) = setup_with_config(config, &[]).await;
    let now = qid_core::util::now_seconds();
    let token = PasswordResetToken {
        id: "reset-cost".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-ciam".to_string(),
        token_hash: qid_core::util::sha256_base64url("known-valid-reset-token"),
        device_id: Some("device-1".to_string()),
        risk_json: serde_json::json!({"score":10}),
        expires_at_epoch_seconds: now + 900,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: now,
    };
    state
        .repo
        .store_password_reset_token(&token)
        .await
        .expect("seed password reset token failed");

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/test/ciam/password-reset/consume")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{
                        "token_id":"reset-cost",
                        "token":"known-valid-reset-token",
                        "device_id":"device-1",
                        "new_password":"new-secure-password",
                        "now_epoch_seconds":1800000200
                    }"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let credential = state
        .repo
        .get_password_credential("user-ciam")
        .await
        .unwrap()
        .expect("the reset stored a credential");
    assert!(
        credential.hash.contains("m=32768"),
        "the realm's memory cost applies: {}",
        credential.hash
    );
    assert!(
        credential.hash.contains("t=3"),
        "the realm's time cost applies: {}",
        credential.hash
    );
}

#[derive(Default)]
struct VerificationDelivery {
    requests: std::sync::Mutex<Vec<qid_core::notification::NotificationRequest>>,
    outcome: AtomicU16,
    block: AtomicBool,
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    finished: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl qid_core::notification::NotificationTransport for VerificationDelivery {
    async fn send(
        &self,
        request: qid_core::notification::NotificationRequest,
    ) -> Result<qid_core::notification::NotificationResponse, String> {
        // Even debug logging by a transport must not reveal delivery content.
        tracing::debug!(?request, "mock delivery");
        self.requests.lock().unwrap().push(request.clone());
        self.started.notify_one();
        if self.block.load(Ordering::Relaxed) {
            self.release.notified().await;
        }
        let status = self.outcome.load(Ordering::Relaxed);
        if status == 0 {
            self.finished.notify_one();
            return Err(format!("untrusted adapter error {}", request.body));
        }
        self.finished.notify_one();
        Ok(qid_core::notification::NotificationResponse {
            status,
            sent: status != 202,
            provider_message_id: Some(request.body),
        })
    }
}

fn verification_config() -> QidConfig {
    let mut config = test_helpers::test_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com/private-adapter".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 16,
    });
    config
}

async fn verification_post(
    app: &axum::Router,
    realm: &str,
    action: &str,
    cookie: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/v1/{realm}/ciam/verification/{action}"))
        .header("Content-Type", "application/json");
    if let Some(cookie) = cookie {
        req = req.header("Cookie", cookie);
    }
    app.clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn delivered(
    app: &axum::Router,
    cookie: &str,
    delivery: &VerificationDelivery,
) -> (String, String) {
    let response =
        verification_post(app, "test", "issue", Some(cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await;
    assert_eq!(body.as_object().unwrap().len(), 2);
    let id = body["challenge_id"].as_str().unwrap().to_owned();
    let requests = delivery.requests.lock().unwrap();
    let request = requests.last().unwrap();
    assert_eq!(
        request.channel,
        qid_core::notification::NotificationChannel::Email
    );
    assert_eq!(request.recipient, "ciam@example.com");
    assert!(request.body.contains(&id));
    let code = request
        .body
        .lines()
        .find_map(|line| line.strip_prefix("Code: "))
        .unwrap()
        .to_owned();
    assert_eq!(code.len(), 43);
    let debug = format!("{request:?}");
    for secret in [&code, &request.recipient, &request.provider] {
        assert!(!debug.contains(secret));
        assert!(!body.to_string().contains(secret));
    }
    (id, code)
}

fn confirmation(id: &str, code: &str) -> serde_json::Value {
    serde_json::json!({"challenge_id":id,"code":code})
}

#[tokio::test]
async fn email_verification_requires_session_configuration_and_accepted_delivery() {
    let delivery = Arc::new(VerificationDelivery::default());
    for (config, transport) in [
        (test_helpers::test_config(), None),
        (verification_config(), None),
        (
            test_helpers::test_config(),
            Some(delivery.clone() as Arc<dyn qid_core::notification::NotificationTransport>),
        ),
    ] {
        let (app, state) = setup_with_transport(config, &[], transport).await;
        assert_eq!(
            verification_post(&app, "test", "issue", None, serde_json::json!({}))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = add_session(&state, "user-ciam").await;
        assert_eq!(
            verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({}))
                .await
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let (app, state) =
        setup_with_transport(verification_config(), &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    // No request authority other than the session and trusted stored email.
    for field in [
        "user_id",
        "address",
        "channel",
        "purpose",
        "now_epoch_seconds",
        "ttl_seconds",
        "code_hash",
        "expires_at_epoch_seconds",
    ] {
        assert_eq!(
            verification_post(
                &app,
                "test",
                "issue",
                Some(&cookie),
                serde_json::json!({field:"forged"})
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
        let mut body = confirmation("unknown", "code");
        body[field] = "forged".into();
        assert_eq!(
            verification_post(&app, "test", "confirm", Some(&cookie), body)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    for status in [0, 202, 400, 500] {
        delivery.outcome.store(status, Ordering::Relaxed);
        let response =
            verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = json(response).await;
        assert_eq!(body.as_object().unwrap().len(), 1);
        let request = delivery.requests.lock().unwrap().last().unwrap().clone();
        let id = request
            .body
            .lines()
            .next()
            .unwrap()
            .strip_prefix("Email verification challenge: ")
            .unwrap();
        // Failed delivery is not success: no challenge id, secret or audit,
        // but the admitted challenge persists and spends the issuance budget.
        assert!(!body.to_string().contains(id));
        assert!(!body.to_string().contains("Code:"));
        assert!(!body.to_string().contains(&request.recipient));
        let stored = state
            .repo
            .get_ciam_verification_challenge(&"test".into(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.attempt_count, 0);
        assert!(stored.consumed_at_epoch_seconds.is_none());
        let debug = format!("{request:?}");
        assert!(!debug.contains(&request.body));
        assert!(!debug.contains(&request.recipient));
    }
    assert!(
        state
            .repo
            .list_audit_events(Some(&"test".into()), 100)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn email_verification_survives_state_restart_is_session_bound_and_one_use() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let (app, state) =
        setup_with_transport(verification_config(), &["other"], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let (id, code) = delivered(&app, &cookie, &delivery).await;
    let challenge = state
        .repo
        .get_ciam_verification_challenge(&"test".into(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        challenge.expires_at_epoch_seconds - challenge.created_at_epoch_seconds,
        600
    );
    assert!(!serde_json::to_string(&challenge).unwrap().contains(&code));
    let audits = state
        .repo
        .list_audit_events(Some(&"test".into()), 100)
        .await
        .unwrap();
    let audit = serde_json::to_string(&audits).unwrap();
    assert!(audit.contains(&id));
    assert!(audit.contains("200"));
    for secret in [
        &code,
        "ciam@example.com",
        "private-adapter",
        "provider_message_id",
    ] {
        assert!(!audit.contains(secret));
    }
    assert_eq!(
        verification_post(&app, "test", "confirm", None, confirmation(&id, &code))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verification_post(
            &app,
            "other",
            "confirm",
            Some(&cookie),
            confirmation(&id, &code)
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut user = state
        .repo
        .get_user_by_id("user-ciam")
        .await
        .unwrap()
        .unwrap();
    user.id = "another-user".into();
    user.email = Some("another@example.com".into());
    state.repo.create_user(&user).await.unwrap();
    let other_cookie = add_session(&state, &user.id).await;
    assert_eq!(
        verification_post(
            &app,
            "test",
            "confirm",
            Some(&other_cookie),
            confirmation(&id, &code)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    user.id = "realm-other-user".into();
    user.realm_id = "other".into();
    state.repo.create_user(&user).await.unwrap();
    let foreign_cookie = add_session_in_realm(&state, "other", &user.id).await;
    assert_eq!(
        verification_post(
            &app,
            "other",
            "confirm",
            Some(&foreign_cookie),
            confirmation(&id, &code)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        state
            .repo
            .get_ciam_verification_challenge(&"test".into(), &id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        0
    );
    // Fresh state has no transport. Confirmation is based only on persisted
    // authority, so it works after a restart/outage.
    let fresh = Arc::new(
        SharedState::new(
            state.config.clone(),
            state.repo.clone(),
            Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests")),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let app = qid_resource::resource_routes(&fresh.paths).with_state(fresh);
    for (status, verified) in [(StatusCode::OK, true), (StatusCode::BAD_REQUEST, true)] {
        assert_eq!(
            verification_post(
                &app,
                "test",
                "confirm",
                Some(&cookie),
                confirmation(&id, &code)
            )
            .await
            .status(),
            status
        );
        assert_eq!(
            state
                .repo
                .get_user_by_id("user-ciam")
                .await
                .unwrap()
                .unwrap()
                .email_verified,
            verified
        );
    }
    let row = state
        .repo
        .get_ciam_verification_challenge(&"test".into(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.attempt_count, 1);
    assert!(row.consumed_at_epoch_seconds.is_some());
}

#[tokio::test]
async fn email_verification_bounds_attempts_rejects_stale_email_and_expiry() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(204, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .email_verification
        .max_attempts = 2;
    config.realms[0]
        .authentication
        .email_verification
        .ttl_seconds = 60;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let (id, code) = delivered(&app, &cookie, &delivery).await;
    assert_eq!(
        verification_post(
            &app,
            "test",
            "confirm",
            Some(&cookie),
            confirmation(&id, &"x".repeat(129))
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    for candidate in ["wrong", "", &code] {
        assert_eq!(
            verification_post(
                &app,
                "test",
                "confirm",
                Some(&cookie),
                confirmation(&id, candidate)
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let row = state
        .repo
        .get_ciam_verification_challenge(&"test".into(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.expires_at_epoch_seconds - row.created_at_epoch_seconds,
        60
    );
    assert_eq!(row.attempt_count, 2);
    assert!(row.consumed_at_epoch_seconds.is_none());
    let (stale, code) = delivered(&app, &cookie, &delivery).await;
    let mut user = state
        .repo
        .get_user_by_id("user-ciam")
        .await
        .unwrap()
        .unwrap();
    user.email = Some("new@example.com".into());
    state.repo.update_user(&user, None).await.unwrap();
    assert_eq!(
        verification_post(
            &app,
            "test",
            "confirm",
            Some(&cookie),
            confirmation(&stale, &code)
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let mut expired = row;
    expired.id = "expired-challenge".into();
    expired.address = "new@example.com".into();
    expired.attempt_count = 0;
    expired.expires_at_epoch_seconds = qid_core::util::now_seconds().saturating_sub(1);
    expired.created_at_epoch_seconds = expired.expires_at_epoch_seconds.saturating_sub(10);
    state
        .repo
        .store_ciam_verification_challenge(&expired)
        .await
        .unwrap();
    for id in [&expired.id, "unknown"] {
        assert_eq!(
            verification_post(
                &app,
                "test",
                "confirm",
                Some(&cookie),
                confirmation(id, &code)
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    for id in [&stale, &expired.id] {
        let row = state
            .repo
            .get_ciam_verification_challenge(&"test".into(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.attempt_count, 0);
        assert!(row.consumed_at_epoch_seconds.is_none());
    }
    assert!(
        !state
            .repo
            .get_user_by_id("user-ciam")
            .await
            .unwrap()
            .unwrap()
            .email_verified
    );
}

#[tokio::test]
async fn email_verification_delivery_failures_do_not_expose_secrets() {
    let delivery = Arc::new(VerificationDelivery::default());
    let (app, state) =
        setup_with_transport(verification_config(), &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    delivery.outcome.store(200, Ordering::Relaxed);
    let _ = delivered(&app, &cookie, &delivery).await;
    delivery.outcome.store(0, Ordering::Relaxed);
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = json(response).await;
    assert_eq!(body["error"], "email verification delivery unavailable");

    // Both admitted challenges persist unconsumed: failed delivery spends the
    // per-account issuance budget instead of bypassing it.
    let ids: Vec<String> = {
        let requests = delivery.requests.lock().unwrap();
        assert_eq!(
            requests.len(),
            2,
            "both delivery attempts reached the adapter"
        );
        requests
            .iter()
            .map(|request| {
                request
                    .body
                    .lines()
                    .next()
                    .unwrap()
                    .strip_prefix("Email verification challenge: ")
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    for id in &ids {
        let stored = state
            .repo
            .get_ciam_verification_challenge(&"test".into(), id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.attempt_count, 0);
        assert!(stored.consumed_at_epoch_seconds.is_none());
    }
    let requests = delivery.requests.lock().unwrap();
    for request in requests.iter() {
        let code = request
            .body
            .lines()
            .find_map(|line| line.strip_prefix("Code: "))
            .unwrap();
        let debug = format!("{request:?}");
        for secret in [
            code,
            &request.recipient,
            &request.provider,
            "untrusted adapter error",
        ] {
            assert!(
                !debug.contains(secret),
                "request debug output exposed delivery data"
            );
            assert!(
                !body.to_string().contains(secret),
                "response exposed delivery data"
            );
        }
    }
}

// Acquiring all slots proves every previously accepted background task has
// completed persistence, transport and audit, without sleep/poll timing guesses.
async fn drain_reset_deliveries(state: &SharedState<SqlRepository>, limit: u32) {
    drop(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            state
                .notification_delivery_slots
                .clone()
                .acquire_many_owned(limit),
        )
        .await
        .expect("reset tasks did not release capacity")
        .unwrap(),
    );
}

#[tokio::test]
async fn ciam_password_reset_concurrent_budget_suppression_is_generic() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .password_reset
        .max_issuances_per_window = 2;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let unknown = post_password_reset_issue(&app, "test", "unknown").await;
    assert_eq!(unknown.status(), StatusCode::ACCEPTED);
    let expected = json(unknown).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = app.clone();
        let barrier = barrier.clone();
        let expected = expected.clone();
        tasks.spawn(async move {
            barrier.wait().await;
            let response = post_password_reset_issue(&app, "test", "user-ciam").await;
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert_eq!(json(response).await, expected);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    drain_reset_deliveries(&state, 16).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 2);
    assert_eq!(
        state
            .repo
            .list_audit_events(Some(&"test".into()), 100)
            .await
            .unwrap()
            .len(),
        2
    );
    // Releasing task capacity does not release the persisted issuance budget.
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(json(response).await, expected);
    drain_reset_deliveries(&state, 16).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn ciam_password_reset_failed_delivery_spends_budget_and_releases_capacity() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(0, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .password_reset
        .max_issuances_per_window = 1;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let expected = json(response).await;
    drain_reset_deliveries(&state, 16).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(json(response).await, expected);
    drain_reset_deliveries(&state, 16).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    assert!(
        state
            .repo
            .list_audit_events(Some(&"test".into()), 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn ciam_password_reset_capacity_suppression_is_generic_and_does_not_spend_budget() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    delivery.block.store(true, Ordering::Relaxed);
    let mut config = verification_config();
    config
        .server
        .notification
        .as_mut()
        .unwrap()
        .max_concurrent_deliveries = 1;
    config.realms[0]
        .authentication
        .password_reset
        .max_issuances_per_window = 2;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let expected = json(response).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        delivery.started.notified(),
    )
    .await
    .unwrap();
    assert_eq!(state.notification_delivery_slots.available_permits(), 0);
    for _ in 0..8 {
        let response = post_password_reset_issue(&app, "test", "user-ciam").await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(json(response).await, expected);
    }
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    delivery.block.store(false, Ordering::Relaxed);
    delivery.release.notify_one();
    drain_reset_deliveries(&state, 1).await;
    // A second token can still be issued: capacity-suppressed requests made no
    // persisted token, consumed no issuance budget, and were never queued.
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(json(response).await, expected);
    drain_reset_deliveries(&state, 1).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn email_verification_issuance_budget_suppresses_without_new_delivery() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .email_verification
        .max_issuances_per_window = 2;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let _ = delivered(&app, &cookie, &delivery).await;
    let _ = delivered(&app, &cookie, &delivery).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 2);
    // The persisted budget is exhausted: suppression rejects without delivery.
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json(response).await;
    assert_eq!(body["error"], "email verification challenge unavailable");
    assert_eq!(delivery.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn email_verification_capacity_suppression_does_not_spend_budget() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let mut config = verification_config();
    config
        .server
        .notification
        .as_mut()
        .unwrap()
        .max_concurrent_deliveries = 1;
    config.realms[0]
        .authentication
        .email_verification
        .max_issuances_per_window = 1;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let slot = state
        .notification_delivery_slots
        .clone()
        .acquire_owned()
        .await
        .unwrap();

    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(delivery.requests.lock().unwrap().is_empty());
    drop(slot);

    // Capacity suppression does not create a challenge or consume the user's
    // issuance budget; the first delivery after release succeeds.
    let _ = delivered(&app, &cookie, &delivery).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn email_verification_failed_delivery_spends_budget() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(0, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .email_verification
        .max_issuances_per_window = 1;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    // Adapter recovery does not recover the spent budget.
    delivery.outcome.store(200, Ordering::Relaxed);
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn email_verification_issue_requires_current_unverified_owner() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    let (app, state) =
        setup_with_transport(verification_config(), &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    // An already-verified owner is ineligible: rejected before any delivery.
    let mut user = state
        .repo
        .get_user_by_id("user-ciam")
        .await
        .unwrap()
        .unwrap();
    user.email_verified = true;
    state.repo.update_user(&user, None).await.unwrap();
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(delivery.requests.lock().unwrap().is_empty());
    // A changed stored address is the only destination, still unverified.
    user.email_verified = false;
    user.email = Some("new-address@example.com".into());
    state.repo.update_user(&user, None).await.unwrap();
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::OK);
    let request = delivery.requests.lock().unwrap().last().unwrap().clone();
    // The trusted stored address is the only destination; the body carries
    // only the opaque challenge id, secret code and expiry.
    assert_eq!(request.recipient, "new-address@example.com");
}

#[tokio::test]
async fn email_verification_concurrent_request_cannot_bypass_pending_delivery() {
    let delivery = Arc::new(VerificationDelivery::default());
    delivery.outcome.store(200, Ordering::Relaxed);
    delivery.block.store(true, Ordering::Relaxed);
    let mut config = verification_config();
    config.realms[0]
        .authentication
        .email_verification
        .max_issuances_per_window = 1;
    let (app, state) = setup_with_transport(config, &[], Some(delivery.clone())).await;
    let cookie = add_session(&state, "user-ciam").await;
    let first = {
        let app = app.clone();
        let cookie = cookie.clone();
        tokio::spawn(async move {
            verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await
        })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        delivery.started.notified(),
    )
    .await
    .expect("delivery started");
    // Admission is durable before the adapter has accepted the first delivery.
    let id = delivery.requests.lock().unwrap()[0]
        .body
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Email verification challenge: ")
        .unwrap()
        .to_owned();
    let stored = state
        .repo
        .get_ciam_verification_challenge(&"test".into(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.user_id, "user-ciam");
    assert_eq!(stored.attempt_count, 0);
    assert!(stored.consumed_at_epoch_seconds.is_none());
    let second = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})),
    )
    .await
    .expect("second request completes without waiting for delivery");
    assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(second).await["error"],
        "email verification challenge unavailable"
    );
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
    delivery.release.notify_one();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json(response).await["challenge_id"], id);
}

#[tokio::test]
async fn password_screening_refusals_preserve_reset_proof_and_old_credential_for_retry() {
    use qid_core::{models::PasswordCredential, state::PasswordCredentials};
    use sha2::{Digest, Sha256};
    // An unserved loopback TLS socket deterministically times out without Internet.
    let unavailable = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local =
        serde_json::json!({"sha256_hex":[format!("{:x}", Sha256::digest(b"listed-password"))]});
    for source_unavailable in [false, true] {
        let mut config = test_helpers::test_config();
        let password = &mut config.realms[0].authentication.password;
        password.argon2id = Argon2idCostConfig {
            memory_kib: 8,
            time_cost: 1,
            parallelism: 1,
        };
        let mut screening = local.clone();
        if source_unavailable {
            screening["range_url"] =
                format!("https://{}/range", unavailable.local_addr().unwrap()).into();
            screening["timeout_ms"] = 50.into();
        }
        password.screening = Some(serde_json::from_value(screening).unwrap());
        let repaired = qid_crypto::CredentialContext::resolve(&qid_core::config::PasswordConfig {
            screening: Some(serde_json::from_value(local.clone()).unwrap()),
            ..password.clone()
        })
        .unwrap();
        let (app, state) = setup_with_config(config, &[]).await;
        let old = PasswordCredential {
            user_id: "user-ciam".into(),
            hash: repaired.hash("old-password").unwrap(),
            algorithm: qid_crypto::ARGON2ID_ALGORITHM.into(),
        };
        state.repo.store_password_credential(&old).await.unwrap();
        let now = qid_core::util::now_seconds();
        let token = PasswordResetToken {
            id: "screened-reset".into(),
            realm_id: "test".into(),
            user_id: "user-ciam".into(),
            token_hash: qid_core::util::sha256_base64url("reset-proof"),
            device_id: None,
            risk_json: serde_json::json!({}),
            expires_at_epoch_seconds: now + 60,
            consumed_at_epoch_seconds: None,
            created_at_epoch_seconds: now,
        };
        state.repo.store_password_reset_token(&token).await.unwrap();
        let request = |password: &str| {
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/test/ciam/password-reset/consume")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token_id": "screened-reset",
                        "token": "reset-proof",
                        "new_password": password,
                        "now_epoch_seconds": 1
                    })
                    .to_string(),
                ))
                .unwrap()
        };
        let response = app
            .clone()
            .oneshot(request(if source_unavailable {
                "allowed-password"
            } else {
                "listed-password"
            }))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if source_unavailable {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        let body = json(response).await.to_string();
        assert!(body.contains(if source_unavailable {
            "password screening unavailable"
        } else {
            "password_not_allowed"
        }));
        assert!(!body.contains("listed-password"));
        assert!(!body.contains("range"));
        assert_eq!(
            serde_json::to_value(
                state
                    .repo
                    .get_password_reset_token(&token.id)
                    .await
                    .unwrap()
                    .unwrap()
            )
            .unwrap(),
            serde_json::to_value(&token).unwrap()
        );
        assert_eq!(
            state
                .repo
                .get_password_credential("user-ciam")
                .await
                .unwrap()
                .unwrap()
                .hash,
            old.hash
        );
        assert_eq!(
            state
                .repo
                .get_user_by_id("user-ciam")
                .await
                .unwrap()
                .unwrap()
                .failed_login_attempts,
            0
        );
        // Repair the unavailable source (or pick an unlisted password); reuse the exact proof.
        drop(app);
        let mut state = Arc::try_unwrap(state).ok().unwrap();
        state.password_credentials.clear();
        assert!(
            qid_crypto::realm_password_context(&state, "test").is_err(),
            "configured screening must not fall back to an unconfigured context"
        );
        state
            .password_credentials
            .insert("test".into(), Arc::new(repaired));
        let state = Arc::new(state);
        let app = qid_resource::resource_routes(&state.paths).with_state(state.clone());
        assert_eq!(
            app.oneshot(request("allowed-password"))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        let stored = state
            .repo
            .get_password_credential("user-ciam")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            state.password_credentials["test"].verify("allowed-password", &stored),
            (true, false)
        );
        assert!(
            state
                .repo
                .get_password_reset_token(&token.id)
                .await
                .unwrap()
                .unwrap()
                .consumed_at_epoch_seconds
                .is_some()
        );
    }
}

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
    let grant_request = with_cookie(
        Request::builder()
            .method(Method::POST)
            .uri("/api/v1/test/ciam/consent/grants")
            .header("Content-Type", "application/json")
            .body(Body::from(
                r#"{
                    "id":"consent-reuse-1",
                    "realm_id":"ignored",
                    "user_id":"user-ciam",
                    "client_id":"client-reuse",
                    "granted_claims":["email"],
                    "terms_version":"2026-06",
                    "granted_at_epoch_seconds":1800000000,
                    "revoked":false
                }"#,
            ))
            .unwrap(),
        &cookie,
    );
    let grant_response = app.clone().oneshot(grant_request).await.unwrap();
    assert_eq!(grant_response.status(), StatusCode::CREATED);

    // Control: the creating registration's grant counts.
    let evaluate = || {
        with_cookie(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/test/ciam/consent/evaluate")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    r#"{
                        "user_id":"user-ciam",
                        "client_id":"client-reuse",
                        "requested_claims":["sub","email"],
                        "granted_claims":[],
                        "sensitive_claims":["email"]
                    }"#,
                ))
                .unwrap(),
            &cookie,
        )
    };
    let evaluated = json(app.clone().oneshot(evaluate()).await.unwrap()).await;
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
    let reevaluated = json(app.clone().oneshot(evaluate()).await.unwrap()).await;
    assert_eq!(
        reevaluated["evaluation"]["released_claims"],
        serde_json::json!(["sub"])
    );
    assert_eq!(
        reevaluated["evaluation"]["denied_claims"],
        serde_json::json!(["email"])
    );
}
