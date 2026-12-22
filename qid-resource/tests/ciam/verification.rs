use super::ciam::VerificationDelivery;
use super::*;

pub(super) fn verification_config() -> QidConfig {
    let mut config = test_helpers::test_config();
    config.server.notification = Some(qid_core::config::ServerNotificationConfig {
        provider: "https://delivery.example.com/private-adapter".into(),
        timeout_seconds: 10,
        max_concurrent_deliveries: 16,
    });
    config
}

pub(super) async fn verification_post(
    app: &axum::Router,
    realm: &str,
    action: &str,
    cookie: Option<&str>,
    body: serde_json::Value,
) -> axum::response::Response {
    let body = body.to_string();
    post(
        app,
        &format!("/api/v1/{realm}/ciam/verification/{action}"),
        cookie,
        &body,
    )
    .await
}

pub(super) async fn delivered(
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
        assert_eq!(body["error"], "email verification delivery unavailable");
        assert!(!body.to_string().contains(id));
        assert!(!body.to_string().contains("Code:"));
        assert!(!body.to_string().contains(&request.recipient));
        assert!(!body.to_string().contains(&request.body));
        assert!(!body.to_string().contains("untrusted adapter error"));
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
        assert!(!debug.contains(&request.provider));
        assert!(!debug.contains("untrusted adapter error"));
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

// Acquiring all slots proves every previously accepted background task has
// completed persistence, transport and audit, without sleep/poll timing guesses.
