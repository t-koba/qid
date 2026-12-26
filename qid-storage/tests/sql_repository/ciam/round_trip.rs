use super::super::*;

async fn assert_ciam_repository_round_trip(
    repo: &(impl RealmRepository + ClientRepository + UserRepository + CiamRepository),
) {
    repo.create_realm(
        &"tenant-ciam".into(),
        &"realm-ciam".into(),
        "https://ciam.example.com",
        Some("CIAM realm"),
    )
    .await
    .expect("create CIAM realm failed");
    repo.create_user(&User {
        id: "user-ciam".to_string(),
        realm_id: "realm-ciam".to_string(),
        email: Some("ciam@example.com".to_string()),
        email_verified: false,
        display_name: Some("CIAM User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create CIAM user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-ciam",
        "realm-ciam",
        "client-ciam",
    ))
    .await
    .unwrap();
    let consent = CiamConsentGrant {
        client_registration_id: Some("client-ciam".to_string()),
        id: "consent-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        client_id: "client-ciam".to_string(),
        granted_claims: vec!["email".to_string(), "profile".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&consent)
        .await
        .expect("store CIAM consent failed");
    let invalid = CiamConsentGrant {
        granted_at_epoch_seconds: u64::MAX,
        ..consent.clone()
    };
    assert!(repo.store_ciam_consent_grant(&invalid).await.is_err());
    assert_eq!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-ciam"),
            "user-ciam",
            Some("client-ciam")
        )
        .await
        .unwrap(),
        vec![consent]
    );

    let challenge = CiamVerificationChallengeRecord {
        id: "verify-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        channel: "email".to_string(),
        address: "ciam@example.com".to_string(),
        purpose: "email_verification".to_string(),
        code_hash: "hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_800_000_600,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .expect("store CIAM verification failed");
    let realm = RealmId::from("realm-ciam");
    let wrong_realm = RealmId::from("realm-other");
    assert!(
        repo.get_ciam_verification_challenge(&wrong_realm, "verify-1")
            .await
            .expect("wrong-realm CIAM verification lookup failed")
            .is_none(),
        "verification challenges must be hidden outside their realm"
    );
    assert!(
        repo.attempt_ciam_verification_challenge(
            &wrong_realm,
            "verify-1",
            &challenge.code_hash,
            false,
            1_800_000_040,
            5,
        )
        .await
        .is_err(),
        "wrong realm must not consume a verification challenge"
    );
    let unconsumed = repo
        .get_ciam_verification_challenge(&realm, "verify-1")
        .await
        .expect("get CIAM verification after wrong-realm attempt failed")
        .expect("CIAM verification missing");
    assert_eq!(unconsumed.consumed_at_epoch_seconds, None);

    repo.attempt_ciam_verification_challenge(
        &realm,
        "verify-1",
        &challenge.code_hash,
        true,
        1_800_000_050,
        5,
    )
    .await
    .expect("consume CIAM verification failed");
    let consumed = repo
        .get_ciam_verification_challenge(&realm, "verify-1")
        .await
        .expect("get CIAM verification failed")
        .expect("CIAM verification missing");
    assert_eq!(consumed.consumed_at_epoch_seconds, Some(1_800_000_050));

    let link = CiamIdentityLink {
        id: "link-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        provider: "google".to_string(),
        external_subject: "google-subject-1".to_string(),
        external_email: Some("social@example.com".to_string()),
        profile_json: serde_json::json!({"name":"Social User"}),
        linked_at_epoch_seconds: 1_800_000_200,
        verified: true,
    };
    repo.store_ciam_identity_link(&link)
        .await
        .expect("store CIAM identity link failed");
    let links = repo
        .list_ciam_identity_links(&RealmId::from("realm-ciam"), "user-ciam")
        .await
        .expect("list CIAM identity links failed");
    assert_eq!(links, vec![link.clone()]);
    let external = repo
        .get_ciam_identity_link_by_external_subject(
            &RealmId::from("realm-ciam"),
            "google",
            "google-subject-1",
        )
        .await
        .expect("lookup CIAM identity link failed")
        .expect("CIAM identity link missing");
    assert_eq!(external.id, "link-1");
    let mut duplicate = link.clone();
    duplicate.id = "link-duplicate".to_string();
    let duplicate_error = repo
        .store_ciam_identity_link(&duplicate)
        .await
        .expect_err("verified duplicate external subject must be rejected");
    assert!(
        matches!(
            duplicate_error,
            qid_core::error::QidError::BadRequest { .. }
        ),
        "duplicate external subject must be BadRequest, got {duplicate_error:?}"
    );
    assert_eq!(
        repo.list_ciam_identity_links(&RealmId::from("realm-ciam"), "user-ciam")
            .await
            .expect("list CIAM links after duplicate rejection failed"),
        vec![link.clone()],
        "duplicate external subject must not mutate the incumbent"
    );
    let mut invalid = link.clone();
    invalid.id = "link-invalid".to_string();
    invalid.profile_json = serde_json::json!(["not", "object"]);
    assert!(repo.store_ciam_identity_link(&invalid).await.is_err());
    repo.delete_ciam_identity_link(&RealmId::from("realm-ciam"), "link-1")
        .await
        .expect("delete CIAM identity link failed");
    assert!(
        repo.get_ciam_identity_link(&RealmId::from("realm-ciam"), "link-1")
            .await
            .expect("get deleted CIAM identity link failed")
            .is_none()
    );

    let reset = PasswordResetToken {
        id: "reset-1".to_string(),
        realm_id: "realm-ciam".to_string(),
        user_id: "user-ciam".to_string(),
        token_hash: "reset-hash".to_string(),
        device_id: Some("device-1".to_string()),
        risk_json: serde_json::json!({"score": 20}),
        expires_at_epoch_seconds: 1_800_000_900,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };
    repo.store_password_reset_token(&reset)
        .await
        .expect("store password reset token failed");
    repo.consume_password_reset_token("reset-1", 1_800_000_100)
        .await
        .expect("consume password reset token failed");
    let reset = repo
        .get_password_reset_token("reset-1")
        .await
        .expect("get password reset token failed")
        .expect("password reset token missing");
    assert_eq!(reset.consumed_at_epoch_seconds, Some(1_800_000_100));
}

#[tokio::test]
async fn test_sql_ciam_repository_round_trip() {
    let (repo, url) = sql_repo_with_url().await;
    assert_ciam_repository_round_trip(&repo).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let realm = RealmId::from("realm-ciam");
    for (time, revoked) in [(-1_i64, 0_i64), (1, 2)] {
        sqlx::query("UPDATE ciam_consent_grants SET granted_at_epoch_seconds = $1, revoked = $2")
            .bind(time)
            .bind(revoked)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            repo.list_ciam_consent_grants(&realm, "user-ciam", None)
                .await
                .is_err()
        );
    }
    sqlx::query("UPDATE ciam_consent_grants SET revoked = 0, granted_claims_json = 'not json'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(matches!(
        repo.list_ciam_consent_grants(&realm, "user-ciam", Some("client-ciam"))
            .await,
        Err(qid_core::QidError::Storage { .. })
    ));
}

#[tokio::test]
async fn test_file_ciam_repository_round_trip() {
    let repo = file_repo("test_ciam").await;

    assert_ciam_repository_round_trip(&repo).await;
}
