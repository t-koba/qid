use super::ciam::VerificationDelivery;
use super::verification::{delivered, verification_config, verification_post};
use super::*;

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
async fn ciam_password_reset_failed_delivery_is_not_exposed_and_spends_budget() {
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
    let requests = delivery.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    let payload: serde_json::Value = serde_json::from_str(&request.body).unwrap();
    let secret = payload["token"].as_str().unwrap();
    let debug = format!("{request:?}");
    let output = expected.to_string();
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
            .list_audit_events(Some(&"test".into()), 10)
            .await
            .unwrap()
            .is_empty(),
        "failed adapter delivery is not recorded as accepted"
    );
    // Releasing task capacity does not release the persisted issuance budget.
    let response = post_password_reset_issue(&app, "test", "user-ciam").await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(json(response).await, expected);
    drain_reset_deliveries(&state, 16).await;
    assert_eq!(delivery.requests.lock().unwrap().len(), 1);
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
    state
        .repo
        .update_user(
            "test",
            "user-ciam",
            qid_storage::UserPatch::mailbox(Some("ciam@example.com".into()), Some(true)),
        )
        .await
        .unwrap();
    let response =
        verification_post(&app, "test", "issue", Some(&cookie), serde_json::json!({})).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(delivery.requests.lock().unwrap().is_empty());
    // A changed stored address is the only destination, still unverified.
    state
        .repo
        .update_user(
            "test",
            "user-ciam",
            qid_storage::UserPatch::mailbox(Some("new-address@example.com".into()), None),
        )
        .await
        .unwrap();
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
            recipient_hash: Some(qid_core::util::sha256_base64url("ciam@example.com")),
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
                        "new_password": password
                    })
                    .to_string(),
                ))
                .unwrap()
        };
        // Fourteen Unicode scalars exceed the old byte threshold. Reject locally
        // even when screening is unavailable; the same proof remains usable.
        let short = app.clone().oneshot(request(&"é".repeat(14))).await.unwrap();
        assert_eq!(short.status(), StatusCode::BAD_REQUEST);
        assert!(json(short).await.to_string().contains("password_too_short"));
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
