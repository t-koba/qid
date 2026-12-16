//! CIAM contracts: consent grants, progressive profiles, verification challenges, password reset, brands and identity links.

use qid_core::error::QidError;
use qid_core::models::{
    CiamBrand, CiamConsentGrant, CiamIdentityLink, CiamProgressiveProfile,
    CiamVerificationChallengeRecord, PasswordResetToken, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use qid_storage::prelude::*;

pub async fn assert_ciam_consent_grant_owner_conflict<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + CiamRepository,
{
    repo.create_realm(
        &"tenant-consent".into(),
        &"realm-consent".into(),
        "https://consent.example.com",
        Some("Consent realm"),
    )
    .await
    .expect("create consent realm failed");
    repo.create_realm(
        &"tenant-consent".into(),
        &"realm-consent-other".into(),
        "https://consent-other.example.com",
        Some("Other consent realm"),
    )
    .await
    .expect("create other consent realm failed");
    for (id, realm) in [
        ("user-consent", "realm-consent"),
        ("user-consent-other", "realm-consent"),
        ("user-consent-realm", "realm-consent-other"),
    ] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.to_string(),
            email: Some(format!("{id}@example.com")),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create consent user failed");
    }

    repo.create_client(&sample_cross_realm_client(
        "client-consent",
        "realm-consent",
        "client-consent",
    ))
    .await
    .unwrap();
    let grant = CiamConsentGrant {
        client_registration_id: Some("client-consent".to_string()),
        id: "consent-owner-1".to_string(),
        realm_id: "realm-consent".to_string(),
        user_id: "user-consent".to_string(),
        client_id: "client-consent".to_string(),
        granted_claims: vec!["email".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&grant)
        .await
        .expect("store initial consent grant failed");

    let mut updated = grant.clone();
    updated.granted_claims = vec!["email".to_string(), "profile".to_string()];
    updated.granted_at_epoch_seconds = 1_800_000_050;
    repo.store_ciam_consent_grant(&updated)
        .await
        .expect("same-owner consent update failed");
    assert_eq!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-consent")
        )
        .await
        .expect("list same-owner consent failed"),
        vec![updated.clone()]
    );

    let mut cross_user = updated.clone();
    cross_user.user_id = "user-consent-other".to_string();
    cross_user.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_user)
        .await
        .expect_err("cross-user consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-user reuse must conflict, got {error:?}"
    );

    let other_realm_client = sample_cross_realm_client(
        "other-realm-client",
        "realm-consent-other",
        &updated.client_id,
    );
    repo.create_client(&other_realm_client).await.unwrap();
    let mut cross_realm = updated.clone();
    cross_realm.client_registration_id = Some(other_realm_client.id);
    cross_realm.realm_id = "realm-consent-other".to_string();
    cross_realm.user_id = "user-consent-realm".to_string();
    cross_realm.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_realm)
        .await
        .expect_err("cross-realm consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-realm reuse must conflict, got {error:?}"
    );

    let other_client =
        sample_cross_realm_client("other-client-id", &updated.realm_id, "client-other");
    repo.create_client(&other_client).await.unwrap();
    let mut cross_client = updated.clone();
    cross_client.client_registration_id = Some(other_client.id);
    cross_client.client_id = "client-other".to_string();
    cross_client.granted_claims = vec!["phone".to_string()];
    let error = repo
        .store_ciam_consent_grant(&cross_client)
        .await
        .expect_err("cross-client consent ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-client reuse must conflict, got {error:?}"
    );

    assert_eq!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-consent")
        )
        .await
        .expect("list incumbent consent after collisions failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent-other",
            Some("client-consent")
        )
        .await
        .expect("list cross-user consent failed")
        .is_empty()
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent-other"),
            "user-consent-realm",
            Some("client-consent")
        )
        .await
        .expect("list cross-realm consent failed")
        .is_empty()
    );
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent"),
            "user-consent",
            Some("client-other")
        )
        .await
        .expect("list cross-client consent failed")
        .is_empty()
    );
}

pub async fn assert_ciam_progressive_profile_owner_conflict<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId::from("realm-ciam-profile-owner");
    repo.create_realm(
        &TenantId::from("tenant-ciam-profile-owner"),
        &realm,
        "https://ciam-profile-owner.example.com",
        Some("CIAM Profile Owner"),
    )
    .await
    .expect("create CIAM progressive-profile owner realm failed");
    let user = User {
        id: "user-ciam-profile-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("profile-owner@example.com".to_string()),
        email_verified: false,
        display_name: Some("Profile Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM progressive-profile owner user failed");
    let other_user = User {
        id: "user-ciam-profile-other".to_string(),
        realm_id: realm.0.clone(),
        email: Some("profile-other@example.com".to_string()),
        display_name: Some("Other Profile User".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other CIAM progressive-profile user failed");

    let incumbent = CiamProgressiveProfile {
        id: "ciam-progressive-profile-shared-id".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        profile_json: serde_json::json!({"name": "Original"}),
        passwordless_migrated_at: None,
        created_at: 100,
        updated_at: 100,
    };
    repo.store_ciam_progressive_profile(&incumbent)
        .await
        .expect("store initial CIAM progressive profile failed");

    let updated = CiamProgressiveProfile {
        profile_json: serde_json::json!({"name": "Updated"}),
        updated_at: 200,
        ..incumbent.clone()
    };
    repo.store_ciam_progressive_profile(&updated)
        .await
        .expect("same-owner CIAM progressive-profile update failed");
    assert_eq!(
        repo.get_ciam_progressive_profile(&realm, &user.id)
            .await
            .expect("get same-owner CIAM progressive profile failed"),
        Some(updated.clone())
    );

    let changed_identity = CiamProgressiveProfile {
        id: "replacement-ciam-progressive-profile-id".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_ciam_progressive_profile(&changed_identity)
        .await
        .expect_err("same-owner progressive-profile identity change must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "same-owner identity change must conflict, got {error:?}"
    );

    let foreign_owner = CiamProgressiveProfile {
        realm_id: realm.0.clone(),
        user_id: other_user.id.clone(),
        profile_json: serde_json::json!({"name": "Foreign replacement"}),
        updated_at: 300,
        ..updated.clone()
    };
    let error = repo
        .store_ciam_progressive_profile(&foreign_owner)
        .await
        .expect_err("cross-owner progressive-profile ID reuse must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "cross-owner ID reuse must conflict, got {error:?}"
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&realm, &user.id)
            .await
            .expect("get incumbent after refused replacement failed"),
        Some(updated)
    );
    assert!(
        repo.get_ciam_progressive_profile(&realm, &other_user.id)
            .await
            .expect("get foreign profile after refused insert failed")
            .is_none(),
        "cross-owner ID reuse must not create a foreign profile"
    );
}

pub async fn assert_ciam_consent_grant_revoke_idempotent<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + CiamRepository,
{
    repo.create_realm(
        &"tenant-consent-revoke".into(),
        &"realm-consent-revoke".into(),
        "https://consent-revoke.example.com",
        Some("Consent revoke realm"),
    )
    .await
    .expect("create consent revoke realm failed");
    repo.create_user(&User {
        id: "user-consent-revoke".to_string(),
        realm_id: "realm-consent-revoke".to_string(),
        email: Some("user-consent-revoke@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create consent revoke user failed");

    repo.revoke_ciam_consent_grant("consent-revoke-missing", 1_800_000_100)
        .await
        .expect("unknown consent revoke must succeed");
    assert!(
        repo.list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            None
        )
        .await
        .expect("list after unknown consent revoke failed")
        .is_empty(),
        "unknown consent revoke must create no grant"
    );

    repo.create_client(&sample_cross_realm_client(
        "client-consent-revoke",
        "realm-consent-revoke",
        "client-consent-revoke",
    ))
    .await
    .unwrap();
    let grant = CiamConsentGrant {
        client_registration_id: Some("client-consent-revoke".to_string()),
        id: "consent-revoke-1".to_string(),
        realm_id: "realm-consent-revoke".to_string(),
        user_id: "user-consent-revoke".to_string(),
        client_id: "client-consent-revoke".to_string(),
        granted_claims: vec!["email".to_string()],
        terms_version: Some("2026-06".to_string()),
        granted_at_epoch_seconds: 1_800_000_000,
        revoked: false,
    };
    repo.store_ciam_consent_grant(&grant)
        .await
        .expect("store consent grant failed");

    repo.revoke_ciam_consent_grant("consent-revoke-1", 1_800_000_100)
        .await
        .expect("revoke consent grant failed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            Some("client-consent-revoke"),
        )
        .await
        .expect("list revoked consent grant failed");
    assert_eq!(grants.len(), 1, "revocation must keep the incumbent grant");
    assert!(grants[0].revoked, "revocation must mark the grant revoked");

    repo.revoke_ciam_consent_grant("consent-revoke-1", 1_800_000_200)
        .await
        .expect("repeat consent revoke must succeed");
    let grants = repo
        .list_ciam_consent_grants(
            &RealmId::from("realm-consent-revoke"),
            "user-consent-revoke",
            Some("client-consent-revoke"),
        )
        .await
        .expect("list repeat-revoked consent grant failed");
    assert_eq!(grants.len(), 1, "repeat revocation must keep the grant");
    assert!(grants[0].revoked, "incumbent must stay revoked");
}

/// A challenge ID is immutable so a duplicate cannot reset its single-use state.
pub async fn assert_ciam_verification_challenge_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId("realm-ciam-verification-owner".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-verification-owner".to_string()),
        &realm,
        "https://ciam-verification-owner.example.com",
        Some("CIAM Verification Owner"),
    )
    .await
    .expect("create CIAM verification owner realm failed");
    let other_realm = RealmId("realm-ciam-verification-other".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-verification-other".to_string()),
        &other_realm,
        "https://ciam-verification-other.example.com",
        Some("Other CIAM Verification Realm"),
    )
    .await
    .expect("create other CIAM verification realm failed");

    let user = User {
        id: "user-ciam-verification-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("owner@example.com".to_string()),
        email_verified: false,
        display_name: Some("Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM verification owner user failed");
    let other_user = User {
        id: "user-ciam-verification-other".to_string(),
        realm_id: other_realm.0.clone(),
        email: Some("other@example.com".to_string()),
        email_verified: false,
        display_name: Some("Other".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other CIAM verification user failed");

    let challenge = CiamVerificationChallengeRecord {
        id: "ciam-verification-identity".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        channel: "email".to_string(),
        address: "owner@example.com".to_string(),
        purpose: "verify_email".to_string(),
        code_hash: "incumbent-code-hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .expect("store incumbent CIAM verification challenge failed");
    for (attempt_realm, id) in [(&realm, "unknown-challenge"), (&other_realm, &challenge.id)] {
        let err = repo
            .attempt_ciam_verification_challenge(
                attempt_realm,
                id,
                &challenge.code_hash,
                false,
                1_700_000_040,
                5,
            )
            .await
            .expect_err("unknown or foreign-realm challenge consumption must fail");
        assert!(
            matches!(err, qid_core::error::QidError::NotFound { .. }),
            "unknown or foreign-realm consumption must be NotFound, got: {}",
            err.message()
        );
        assert_eq!(
            repo.get_ciam_verification_challenge(&realm, &challenge.id)
                .await
                .expect("get challenge after rejected consumption failed"),
            Some(challenge.clone())
        );
    }
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &challenge.id,
            &challenge.code_hash,
            false,
            1_700_000_101,
            5,
        )
        .await
        .expect_err("an expired challenge must not be consumed");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &challenge.id)
            .await
            .expect("get challenge after expired consumption failed"),
        Some(challenge.clone()),
        "expired consumption must leave the challenge unchanged"
    );
    repo.attempt_ciam_verification_challenge(
        &realm,
        &challenge.id,
        &challenge.code_hash,
        true,
        1_700_000_100,
        5,
    )
    .await
    .expect("a challenge is valid at the inclusive expiry second");
    for (attempt_realm, is_owner) in [(&realm, true), (&other_realm, false)] {
        let err = repo
            .attempt_ciam_verification_challenge(
                attempt_realm,
                &challenge.id,
                &challenge.code_hash,
                true,
                1_700_000_100,
                5,
            )
            .await
            .expect_err("consumed challenge must not be consumed again");
        assert!(
            if is_owner {
                matches!(err, qid_core::error::QidError::Conflict { .. })
            } else {
                matches!(err, qid_core::error::QidError::NotFound { .. })
            },
            "repeat must be Conflict for owner and NotFound for foreign realm, got: {}",
            err.message()
        );
    }

    let bounded = CiamVerificationChallengeRecord {
        id: "ciam-verification-bounded".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        channel: "email".to_string(),
        address: "owner@example.com".to_string(),
        purpose: "verify_email".to_string(),
        code_hash: "bounded-code-hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_ciam_verification_challenge(&bounded)
        .await
        .expect("store bounded CIAM challenge failed");
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            "stale-code-hash",
            false,
            1_700_000_010,
            2,
        )
        .await
        .expect_err("an attempt against a stale challenge hash must fail");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    for attempted_at in [1_700_000_010, 1_700_000_020] {
        repo.attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            &bounded.code_hash,
            false,
            attempted_at,
            2,
        )
        .await
        .expect("wrong codes should be counted until the configured limit");
    }
    let exhausted = repo
        .get_ciam_verification_challenge(&realm, &bounded.id)
        .await
        .expect("read exhausted CIAM challenge failed")
        .expect("bounded CIAM challenge missing");
    assert_eq!(exhausted.attempt_count, 2);
    assert_eq!(exhausted.consumed_at_epoch_seconds, None);
    let err = repo
        .attempt_ciam_verification_challenge(
            &realm,
            &bounded.id,
            &bounded.code_hash,
            false,
            1_700_000_030,
            2,
        )
        .await
        .expect_err("an exhausted CIAM challenge must refuse further attempts");
    assert!(matches!(err, qid_core::error::QidError::Conflict { .. }));
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &bounded.id)
            .await
            .expect("re-read exhausted CIAM challenge failed"),
        Some(exhausted),
        "an exhausted attempt must not mutate the challenge"
    );

    let concurrent = CiamVerificationChallengeRecord {
        id: "ciam-verification-concurrent".to_string(),
        code_hash: "concurrent-code-hash".to_string(),
        attempt_count: 0,
        consumed_at_epoch_seconds: None,
        ..bounded
    };
    repo.store_ciam_verification_challenge(&concurrent)
        .await
        .expect("store concurrent CIAM challenge failed");
    let (a, b, c, d, e) = tokio::join!(
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
        repo.attempt_ciam_verification_challenge(
            &realm,
            &concurrent.id,
            &concurrent.code_hash,
            false,
            1_700_000_010,
            3
        ),
    );
    assert_eq!(
        [&a, &b, &c, &d, &e]
            .iter()
            .filter(|result| result.is_ok())
            .count(),
        3,
        "the cross-backend attempt limit must be atomic under concurrency"
    );
    for result in [&a, &b, &c, &d, &e] {
        if let Err(error) = result {
            assert!(
                matches!(error, qid_core::error::QidError::Conflict { .. }),
                "exhausted concurrent attempts must conflict, got: {}",
                error.message()
            );
        }
    }
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm, &concurrent.id)
            .await
            .expect("read concurrent CIAM challenge failed")
            .expect("concurrent CIAM challenge missing")
            .attempt_count,
        3
    );

    let same_realm_duplicate = CiamVerificationChallengeRecord {
        code_hash: "replacement-code-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..challenge.clone()
    };
    let err = repo
        .store_ciam_verification_challenge(&same_realm_duplicate)
        .await
        .expect_err("a duplicate challenge ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-realm duplicate challenge ID must be a conflict, got: {}",
        err.message()
    );

    let cross_realm_duplicate = CiamVerificationChallengeRecord {
        realm_id: other_realm.0.clone(),
        user_id: other_user.id,
        address: "other@example.com".to_string(),
        code_hash: "foreign-code-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..challenge.clone()
    };
    let err = repo
        .store_ciam_verification_challenge(&cross_realm_duplicate)
        .await
        .expect_err("a challenge ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm duplicate challenge ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_ciam_verification_challenge(&realm, &challenge.id)
        .await
        .expect("get incumbent CIAM verification challenge failed")
        .expect("incumbent CIAM verification challenge must remain stored");
    assert_eq!(
        stored,
        CiamVerificationChallengeRecord {
            attempt_count: 1,
            consumed_at_epoch_seconds: Some(1_700_000_100),
            ..challenge
        }
    );
    assert!(
        repo.get_ciam_verification_challenge(&other_realm, &same_realm_duplicate.id)
            .await
            .expect("get foreign-realm challenge failed")
            .is_none()
    );
}

/// A password-reset token ID is immutable so retries cannot clear consumption.
pub async fn assert_password_reset_token_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + CiamRepository,
{
    let realm = RealmId("realm-password-reset-owner".to_string());
    repo.create_realm(
        &TenantId("tenant-password-reset-owner".to_string()),
        &realm,
        "https://password-reset-owner.example.com",
        Some("Password Reset Owner"),
    )
    .await
    .expect("create password reset owner realm failed");
    let other_realm = RealmId("realm-password-reset-other".to_string());
    repo.create_realm(
        &TenantId("tenant-password-reset-other".to_string()),
        &other_realm,
        "https://password-reset-other.example.com",
        Some("Other Password Reset Realm"),
    )
    .await
    .expect("create other password reset realm failed");

    let user = User {
        id: "user-password-reset-owner".to_string(),
        realm_id: realm.0.clone(),
        email: Some("owner@example.com".to_string()),
        email_verified: true,
        display_name: Some("Owner".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create password reset owner user failed");
    let other_user = User {
        id: "user-password-reset-other".to_string(),
        realm_id: other_realm.0.clone(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other".to_string()),
        ..user.clone()
    };
    repo.create_user(&other_user)
        .await
        .expect("create other password reset user failed");

    let token = PasswordResetToken {
        id: "password-reset-identity".to_string(),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        token_hash: "incumbent-token-hash".to_string(),
        device_id: Some("device-owner".to_string()),
        risk_json: serde_json::json!({"score": 4}),
        expires_at_epoch_seconds: 1_700_000_100,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_700_000_000,
    };
    repo.store_password_reset_token(&token)
        .await
        .expect("store incumbent password reset token failed");
    let err = repo
        .consume_password_reset_token("unknown-password-reset", 1_700_000_040)
        .await
        .expect_err("unknown password reset token consumption must fail");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "unknown consumption must be NotFound, got: {}",
        err.message()
    );
    assert_eq!(
        repo.get_password_reset_token(&token.id)
            .await
            .expect("get token after rejected consumption failed"),
        Some(token.clone())
    );
    repo.consume_password_reset_token(&token.id, 1_700_000_050)
        .await
        .expect("consume incumbent password reset token failed");
    let err = repo
        .consume_password_reset_token(&token.id, 1_700_000_060)
        .await
        .expect_err("consumed password reset token must not be consumed again");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "repeat consumption must be Conflict, got: {}",
        err.message()
    );
    assert_eq!(
        repo.get_password_reset_token(&token.id)
            .await
            .expect("get token after repeat consumption failed")
            .expect("incumbent password reset token must remain stored")
            .consumed_at_epoch_seconds,
        Some(1_700_000_050)
    );

    let same_realm_duplicate = PasswordResetToken {
        token_hash: "replacement-token-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..token.clone()
    };
    let err = repo
        .store_password_reset_token(&same_realm_duplicate)
        .await
        .expect_err("a duplicate token ID in one realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a same-realm duplicate token ID must be a conflict, got: {}",
        err.message()
    );

    let cross_realm_duplicate = PasswordResetToken {
        realm_id: other_realm.0,
        user_id: other_user.id,
        token_hash: "foreign-token-hash".to_string(),
        consumed_at_epoch_seconds: None,
        ..token.clone()
    };
    let err = repo
        .store_password_reset_token(&cross_realm_duplicate)
        .await
        .expect_err("a token ID held by another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a cross-realm duplicate token ID must be a conflict, got: {}",
        err.message()
    );

    let stored = repo
        .get_password_reset_token(&token.id)
        .await
        .expect("get incumbent password reset token failed")
        .expect("incumbent password reset token must remain stored");
    assert_eq!(
        stored,
        PasswordResetToken {
            consumed_at_epoch_seconds: Some(1_700_000_050),
            ..token
        }
    );
}

/// CIAM brand IDs remain tenant-owned through mutable updates and deletes.
pub async fn assert_ciam_brand_tenant_ownership<R>(repo: &R)
where
    R: SaasRepository + RealmRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant_a = format!("tenant-ciam-brand-a-{suffix}");
    let tenant_b = format!("tenant-ciam-brand-b-{suffix}");
    let realm_a = format!("realm-ciam-brand-a-{suffix}");
    let realm_a_update = format!("realm-ciam-brand-a-update-{suffix}");
    let realm_b = format!("realm-ciam-brand-b-{suffix}");
    for (tenant, realm, issuer) in [
        (&tenant_a, &realm_a, "https://brand-a.example.com"),
        (
            &tenant_a,
            &realm_a_update,
            "https://brand-a-update.example.com",
        ),
        (&tenant_b, &realm_b, "https://brand-b.example.com"),
    ] {
        repo.create_realm(
            &TenantId::from(tenant.as_str()),
            &RealmId::from(realm.as_str()),
            issuer,
            Some("CIAM brand ownership realm"),
        )
        .await
        .expect("create CIAM brand ownership realm failed");
    }

    let brand = CiamBrand {
        id: format!("ciam-brand-shared-{suffix}"),
        tenant_id: tenant_a.clone(),
        realm_id: realm_a.clone(),
        display_name: "Customer Blue".to_string(),
        primary_color: "#2f6fed".to_string(),
        logo_uri: Some("https://cdn.example.com/logo.svg".to_string()),
        privacy_policy_uri: Some("https://www.example.com/privacy".to_string()),
        support_uri: Some("https://support.example.com".to_string()),
        terms_version: Some("2026-06".to_string()),
        active: true,
    };
    repo.store_ciam_brand(&brand)
        .await
        .expect("store CIAM brand failed");
    let mut update_attempt = brand.clone();
    update_attempt.display_name = "Updated Customer Blue".to_string();
    update_attempt.primary_color = "#123456".to_string();
    update_attempt.terms_version = Some("2026-07".to_string());
    update_attempt.active = false;
    update_attempt.realm_id = realm_a_update;
    repo.store_ciam_brand(&update_attempt)
        .await
        .expect("same-tenant CIAM brand update failed");
    let mut updated = update_attempt;
    updated.realm_id = realm_a;
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list updated CIAM brand failed"),
        vec![updated.clone()]
    );

    let collision = CiamBrand {
        tenant_id: tenant_b.clone(),
        realm_id: realm_b,
        display_name: "Foreign Customer".to_string(),
        ..updated.clone()
    };
    let error = repo
        .store_ciam_brand(&collision)
        .await
        .expect_err("cross-tenant CIAM brand ID collision must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "CIAM brand ID collision must return Conflict, got {error:?}"
    );
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list incumbent after collision failed"),
        vec![updated.clone()]
    );
    assert!(
        repo.list_ciam_brands(&tenant_b)
            .await
            .expect("list foreign tenant CIAM brands failed")
            .is_empty()
    );

    repo.delete_ciam_brand(&tenant_b, &brand.id)
        .await
        .expect("foreign-tenant CIAM brand delete failed");
    assert_eq!(
        repo.list_ciam_brands(&tenant_a)
            .await
            .expect("list incumbent after foreign-tenant delete failed"),
        vec![updated]
    );
}

/// Identity-link deletion is scoped to its owning realm in both backends.
pub async fn assert_ciam_identity_link_ownership<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-ciam-link-owner-{suffix}"));
    let realm = RealmId::from(format!("realm-ciam-link-owner-{suffix}"));
    repo.create_realm(
        &tenant,
        &realm,
        "https://ciam-link-owner.example.com",
        Some("CIAM identity-link ownership contract"),
    )
    .await
    .expect("create CIAM identity-link owner realm");
    let user = User {
        id: format!("user-ciam-link-owner-{suffix}"),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    let foreign_user = User {
        id: format!("user-ciam-link-foreign-{suffix}"),
        ..user.clone()
    };
    for owner in [&user, &foreign_user] {
        repo.create_user(owner)
            .await
            .expect("create CIAM identity-link contract user");
    }

    let mut incumbent = CiamIdentityLink {
        id: format!("ciam-link-owner-{suffix}"),
        realm_id: realm.0.clone(),
        user_id: user.id.clone(),
        provider: "example-idp".to_string(),
        external_subject: format!("subject-{suffix}"),
        external_email: Some("original@example.com".to_string()),
        profile_json: serde_json::json!({"name": "Original"}),
        linked_at_epoch_seconds: 100,
        verified: false,
    };
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("store initial CIAM identity link");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get initial CIAM identity link"),
        Some(incumbent.clone())
    );

    incumbent.external_email = Some("updated@example.com".to_string());
    incumbent.profile_json = serde_json::json!({"name": "Updated"});
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("same-owner CIAM identity-link contact/profile update");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after contact/profile update"),
        Some(incumbent.clone())
    );

    incumbent.verified = true;
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("promote CIAM identity link to verified");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after verified promotion"),
        Some(incumbent.clone())
    );

    incumbent.profile_json = serde_json::json!({"name": "Updated after verification"});
    repo.store_ciam_identity_link(&incumbent)
        .await
        .expect("same-owner CIAM identity-link profile update after promotion");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after verified profile update"),
        Some(incumbent.clone())
    );

    let downgrade = CiamIdentityLink {
        verified: false,
        profile_json: serde_json::json!({"name": "Must not persist"}),
        ..incumbent.clone()
    };
    let error = repo
        .store_ciam_identity_link(&downgrade)
        .await
        .expect_err("verified CIAM identity link must not be downgraded");
    assert!(
        matches!(error, qid_core::error::QidError::BadRequest { .. }),
        "verified downgrade must be refused, got {error:?}"
    );
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &incumbent.id)
            .await
            .expect("get CIAM identity link after refused downgrade"),
        Some(incumbent.clone())
    );

    // Owner mismatch must conflict even when the attempted write also downgrades verification.
    for verified in [false, true] {
        let collision = CiamIdentityLink {
            user_id: foreign_user.id.clone(),
            external_email: Some("foreign@example.com".to_string()),
            profile_json: serde_json::json!({"name": "Foreign replacement"}),
            verified,
            ..incumbent.clone()
        };
        let error = repo
            .store_ciam_identity_link(&collision)
            .await
            .expect_err("cross-owner CIAM identity-link ID reuse must conflict");
        assert!(
            matches!(error, qid_core::error::QidError::Conflict { .. }),
            "cross-owner ID reuse must conflict, got {error:?}"
        );
        assert_eq!(
            repo.get_ciam_identity_link(&realm, &incumbent.id)
                .await
                .expect("get incumbent CIAM identity link after refused replacement"),
            Some(incumbent.clone())
        );
        assert_eq!(
            repo.list_ciam_identity_links(&realm, &user.id)
                .await
                .expect("list incumbent owner's CIAM identity links"),
            vec![incumbent.clone()],
            "refused replacement must preserve the owner's sole link"
        );
        assert!(
            repo.list_ciam_identity_links(&realm, &foreign_user.id)
                .await
                .expect("list foreign user's CIAM identity links")
                .is_empty(),
            "cross-owner ID reuse must not create a foreign user's link"
        );
    }
}

/// Competing verified links must have one unchanged winner and domain-error losers.
pub async fn assert_ciam_identity_link_concurrent_subject<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository + Clone + Send + Sync + 'static,
{
    let realm = RealmId("realm-ciam-link-race".to_string());
    repo.create_realm(
        &TenantId("tenant-ciam-link-race".to_string()),
        &realm,
        "https://ciam-link-race.example.com",
        None,
    )
    .await
    .expect("create CIAM identity-link race realm");
    let user = User {
        id: "user-ciam-link-race".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create CIAM identity-link race user");

    // Release all contenders together, exceeding the SQL pool's ten connections
    // so reads overlap before insertion. This bounded schedule exercises the
    // former check-then-insert race, unlike sequential duplicate assertions.
    const CONTENDERS: usize = 40;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(CONTENDERS));
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..CONTENDERS {
        let repo = repo.clone();
        let barrier = barrier.clone();
        let link = CiamIdentityLink {
            id: format!("ciam-link-race-{index}"),
            realm_id: realm.0.clone(),
            user_id: user.id.clone(),
            provider: "example-idp".to_string(),
            external_subject: "contended-subject".to_string(),
            external_email: Some(format!("contender-{index}@example.com")),
            profile_json: serde_json::json!({"contender": index}),
            linked_at_epoch_seconds: 100 + index as u64,
            verified: true,
        };
        tasks.spawn(async move {
            barrier.wait().await;
            let result = repo.store_ciam_identity_link(&link).await;
            (link, result)
        });
    }
    // Drain every writer before asserting, including on a classifier regression.
    let mut outcomes = Vec::new();
    while let Some(outcome) = tasks.join_next().await {
        outcomes.push(outcome.expect("CIAM identity-link contender panicked"));
    }
    let mut winners = Vec::new();
    for (link, result) in outcomes {
        match result {
            Ok(()) => winners.push(link),
            Err(error) => assert!(
                matches!(error, QidError::BadRequest { .. }),
                "competing verified link {} must return BadRequest, got {error:?}",
                link.id
            ),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one verified link must win");
    assert_eq!(
        repo.list_ciam_identity_links(&realm, &user.id)
            .await
            .expect("list CIAM identity links after contention"),
        winners,
        "only the unchanged winning link may persist"
    );
    let winner = &winners[0];
    assert_eq!(
        repo.get_ciam_identity_link_by_external_subject(
            &realm,
            &winner.provider,
            &winner.external_subject,
        )
        .await
        .expect("resolve contended external subject"),
        Some(winner.clone())
    );
}

pub async fn assert_ciam_identity_link_delete_scope<R>(repo: &R)
where
    R: CiamRepository + RealmRepository + UserRepository,
{
    let suffix = ulid::Ulid::new();
    let tenant = TenantId::from(format!("tenant-ciam-link-delete-{suffix}"));
    let foreign_tenant = TenantId::from(format!("tenant-ciam-link-foreign-{suffix}"));
    let realm = RealmId::from(format!("realm-ciam-link-delete-{suffix}"));
    let foreign_realm = RealmId::from(format!("realm-ciam-link-foreign-{suffix}"));
    let user_id = format!("user-ciam-link-delete-{suffix}");
    repo.create_realm(
        &tenant,
        &realm,
        "https://ciam-link-delete.example.com",
        Some("CIAM identity-link deletion contract"),
    )
    .await
    .expect("create CIAM identity-link realm");
    repo.create_realm(
        &foreign_tenant,
        &foreign_realm,
        "https://ciam-link-foreign.example.com",
        Some("Foreign CIAM identity-link deletion realm"),
    )
    .await
    .expect("create foreign CIAM identity-link realm");
    repo.create_user(&User {
        id: user_id.clone(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create CIAM identity-link user");

    let link = CiamIdentityLink {
        id: format!("ciam-link-delete-{suffix}"),
        realm_id: realm.0.clone(),
        user_id,
        provider: "example-idp".to_string(),
        external_subject: format!("subject-{suffix}"),
        external_email: None,
        profile_json: serde_json::json!({"name": "CIAM test subject"}),
        linked_at_epoch_seconds: 100,
        verified: true,
    };
    repo.store_ciam_identity_link(&link)
        .await
        .expect("store CIAM identity link");

    repo.delete_ciam_identity_link(&foreign_realm, &link.id)
        .await
        .expect("foreign-realm CIAM identity-link delete should be a no-op");
    assert_eq!(
        repo.get_ciam_identity_link(&realm, &link.id)
            .await
            .expect("get CIAM identity link after foreign-realm delete"),
        Some(link.clone()),
        "foreign-realm delete must preserve the incumbent link"
    );

    repo.delete_ciam_identity_link(&realm, &link.id)
        .await
        .expect("owning-realm CIAM identity-link delete");
    assert!(
        repo.get_ciam_identity_link(&realm, &link.id)
            .await
            .expect("get CIAM identity link after owner delete")
            .is_none(),
        "owning-realm delete must remove the link"
    );
}
