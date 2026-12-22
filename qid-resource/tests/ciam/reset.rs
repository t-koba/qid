use super::ciam::VerificationDelivery;
use super::verification::verification_config;
use super::*;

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
        let body = body.to_string();
        let response = post(&app, "/api/v1/test/ciam/password-reset/issue", None, &body).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{field}");
    }
}

#[tokio::test]
async fn ciam_password_reset_validates_and_atomically_replaces_credentials() {
    for with_pepper in [false, true] {
        let pepper_path = with_pepper.then(|| {
            let path = std::env::temp_dir().join(format!("qid-reset-pepper-{}", ulid::Ulid::new()));
            std::fs::write(&path, b"test-only-reset-pepper").unwrap();
            path
        });
        let mut config = test_helpers::test_config();
        config.realms[0].authentication.password.argon2id = Argon2idCostConfig {
            memory_kib: 1024,
            time_cost: 1,
            parallelism: 1,
        };
        if let Some(path) = &pepper_path {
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
        }
        assert_atomic_password_reset(config).await;
        if let Some(path) = pepper_path {
            std::fs::remove_file(path).unwrap();
        }
    }
}

async fn assert_atomic_password_reset(config: QidConfig) {
    let cost = config.realms[0].authentication.password.argon2id;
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

    let response = post(
        &app,
        "/api/v1/test/ciam/password-reset/consume",
        None,
        r#"{
            "token_id":"reset-known",
            "token":"wrong-reset-token",
            "device_id":"device-1",
            "new_password":"new-secure-password",
            "now_epoch_seconds":1800000200
        }"#,
    )
    .await;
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
        let body = serde_json::json!({
            "token_id": "reset-known", "token": expected_token,
            "device_id": "device-1", "new_password": password,
            "now_epoch_seconds": 1
        })
        .to_string();
        let response = post(
            &app,
            &format!("/api/v1/{realm}/ciam/password-reset/consume"),
            None,
            &body,
        )
        .await;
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
            assert!(
                credential.hash.contains(&format!("m={}", cost.memory_kib))
                    && credential.hash.contains(&format!("t={}", cost.time_cost)),
                "the realm's Argon2id cost applies: {}",
                credential.hash
            );
            assert_eq!(credential.algorithm, qid_crypto::ARGON2ID_ALGORITHM);
            assert!(token.consumed_at_epoch_seconds.unwrap() >= now);
        }
    }
}
