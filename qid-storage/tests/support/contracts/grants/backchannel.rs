use super::*;
use qid_core::models::{BackchannelAuthenticationGrant, ClientNotificationToken, User};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use std::sync::Arc;
use tokio::sync::Barrier;

/// The create-only contract of a backchannel authentication grant: the
/// `auth_req_id_hash` names one grant, so a second grant with the same hash
/// is refused with `Conflict` and the incumbent keeps its owner, payload,
/// approval, consumed and poll state.
pub async fn assert_backchannel_authentication_grant_create_only<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-backchannel-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-backchannel-contract".to_string()),
        &realm,
        "https://backchannel-contract.example.com",
        Some("Backchannel Contract Realm"),
    )
    .await
    .expect("create backchannel contract realm failed");
    let approver = User {
        id: "user-backchannel-contract".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&approver)
        .await
        .expect("create backchannel contract user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-backchannel-contract",
        "realm-backchannel-contract",
        "client-backchannel-contract",
    ))
    .await
    .unwrap();
    let incumbent = BackchannelAuthenticationGrant {
        client_registration_id: Some("client-backchannel-contract".into()),
        resource: vec!["https://api.example.com/ciba".into()],
        audience: vec!["api://ciba".into()],
        auth_req_id_hash: "auth-req-contract".into(),
        client_id: "client-backchannel-contract".into(),
        realm_id: "realm-backchannel-contract".into(),
        login_hint: "user@example.com".into(),
        binding_message: Some("bind-one".into()),
        scopes: vec!["openid".to_string()],
        user_id: Some("user-backchannel-contract".into()),
        expires_at: 3000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        client_notification_token: None,
        created_at: 1,
    };
    repo.store_backchannel_authentication_grant(&incumbent)
        .await
        .expect("store initial backchannel grant");
    let target = qid_storage::GrantKey::Backchannel(incumbent.auth_req_id_hash.clone());
    assert_poll_pacing(repo, target.clone()).await;
    repo.decide_backchannel_authentication_grant(
        &incumbent.auth_req_id_hash,
        "user-backchannel-contract",
        1200,
        true,
    )
    .await
    .expect("approve initial backchannel grant");
    // A delayed poll after approval must leave the recorded pacing unchanged.
    repo.record_pending_poll(target.clone(), 1201)
        .await
        .unwrap();
    assert_approved_redemption(repo, target, "user-backchannel-contract").await;

    // A second grant for the same hash is refused, even with a changed owner
    // and payload and reset lifecycle fields.
    repo.create_realm(
        &"tenant".into(),
        &"other-realm".into(),
        "https://other-fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "other-client",
        "other-realm",
        "other-client",
    ))
    .await
    .unwrap();
    let duplicate = BackchannelAuthenticationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: incumbent.auth_req_id_hash.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        login_hint: "other@example.com".into(),
        binding_message: Some("other-bind".into()),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        client_notification_token: None,
        created_at: 2,
    };
    let error = repo
        .store_backchannel_authentication_grant(&duplicate)
        .await
        .expect_err("duplicate auth request ID must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate auth request ID returned {error:?}"
    );
    let stored = repo
        .get_backchannel_authentication_grant(&incumbent.auth_req_id_hash)
        .await
        .expect("get incumbent backchannel grant")
        .expect("incumbent backchannel grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.login_hint, incumbent.login_hint);
    assert_eq!(stored.binding_message, incumbent.binding_message);
    assert_eq!(stored.scopes, incumbent.scopes);
    assert_eq!(stored.resource, incumbent.resource);
    assert_eq!(stored.audience, incumbent.audience);
    assert_eq!(stored.user_id.as_deref(), Some("user-backchannel-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(
        stored.consumed,
        "duplicate reset the consumed backchannel grant"
    );
    assert_eq!(stored.last_poll_at, Some(1100));
    assert_eq!(stored.poll_interval_seconds, 10);
    assert_eq!(stored.expires_at, incumbent.expires_at);
    assert_eq!(stored.created_at, incumbent.created_at);
}

/// A backchannel grant is approved once, and only while pending and live:
/// a second approval conflicts and leaves the first approver intact, and an
/// expired or consumed grant cannot be approved at all. Approval is keyed
/// on `approved_at`, because issuance already records the subject in
/// `user_id`.
pub async fn assert_backchannel_authentication_grant_decision_is_one_time_and_live<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-backchannel-approval-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-backchannel-approval-contract".to_string()),
        &realm,
        "https://backchannel-approval-contract.example.com",
        None,
    )
    .await
    .expect("create backchannel approval contract realm failed");
    for id in ["backchannel-approval-first", "backchannel-approval-second"] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.0.clone(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create backchannel approval contract user failed");
    }
    repo.create_client(&sample_cross_realm_client(
        "backchannel-approval-contract-client",
        "realm-backchannel-approval-contract",
        "backchannel-approval-contract-client",
    ))
    .await
    .unwrap();
    let pending = BackchannelAuthenticationGrant {
        client_registration_id: Some("backchannel-approval-contract-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: "auth-req-approval-contract".into(),
        client_id: "backchannel-approval-contract-client".into(),
        realm_id: "realm-backchannel-approval-contract".into(),
        login_hint: "user@example.com".into(),
        binding_message: None,
        scopes: vec!["openid".to_string()],
        user_id: Some("backchannel-approval-first".into()),
        client_notification_token: Some(ClientNotificationToken::new(
            "ciba-notification-secret".into(),
        )),
        expires_at: 3000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_backchannel_authentication_grant(&pending)
        .await
        .expect("store pending backchannel grant");
    for approved in [true, false] {
        assert!(matches!(
            repo.decide_backchannel_authentication_grant(
                &pending.auth_req_id_hash,
                "backchannel-approval-second",
                1100,
                approved
            )
            .await,
            Err(qid_core::QidError::Unauthorized { .. })
        ));
    }
    let notification_token = repo
        .decide_backchannel_authentication_grant(
            &pending.auth_req_id_hash,
            "backchannel-approval-first",
            1200,
            true,
        )
        .await
        .expect("first approval must succeed");
    assert_eq!(
        notification_token,
        Some(ClientNotificationToken::new(
            "ciba-notification-secret".into()
        ))
    );
    assert!(
        !format!("{notification_token:?}").contains("ciba-notification-secret"),
        "notification credentials must not appear in Debug output"
    );
    let stored = repo
        .get_backchannel_authentication_grant(&pending.auth_req_id_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.client_notification_token, None);
    let error = repo
        .decide_backchannel_authentication_grant(
            &pending.auth_req_id_hash,
            "backchannel-approval-second",
            1300,
            true,
        )
        .await
        .expect_err("second approval must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "second approval returned {error:?}"
    );
    let stored = repo
        .get_backchannel_authentication_grant(&pending.auth_req_id_hash)
        .await
        .expect("get approved backchannel grant")
        .expect("approved backchannel grant missing");
    assert_eq!(
        stored.user_id.as_deref(),
        Some("backchannel-approval-first")
    );
    assert_eq!(stored.approved_at, Some(1200));
    assert_eq!(stored.denied_at, None);
    assert!(!stored.consumed);
    let error = repo
        .decide_backchannel_authentication_grant(
            &pending.auth_req_id_hash,
            "backchannel-approval-second",
            1300,
            false,
        )
        .await
        .expect_err("denial after approval must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "denial after approval returned {error:?}"
    );

    let denial = BackchannelAuthenticationGrant {
        auth_req_id_hash: "auth-req-denial-contract".into(),
        ..pending.clone()
    };
    repo.store_backchannel_authentication_grant(&denial)
        .await
        .expect("store pending backchannel denial grant");
    let notification_token = repo
        .decide_backchannel_authentication_grant(
            &denial.auth_req_id_hash,
            "backchannel-approval-first",
            1500,
            false,
        )
        .await
        .expect("first denial must succeed");
    assert_eq!(
        notification_token,
        Some(ClientNotificationToken::new(
            "ciba-notification-secret".into()
        ))
    );
    let stored = repo
        .get_backchannel_authentication_grant(&denial.auth_req_id_hash)
        .await
        .expect("get denied backchannel grant")
        .expect("denied backchannel grant missing");
    assert_eq!(
        stored.user_id.as_deref(),
        Some("backchannel-approval-first")
    );
    assert_eq!(stored.approved_at, None);
    assert_eq!(stored.denied_at, Some(1500));
    assert_eq!(stored.client_notification_token, None);
    for error in [
        repo.decide_backchannel_authentication_grant(
            &denial.auth_req_id_hash,
            "backchannel-approval-second",
            1600,
            true,
        )
        .await
        .expect_err("approval after denial must conflict"),
        repo.decide_backchannel_authentication_grant(
            &denial.auth_req_id_hash,
            "backchannel-approval-second",
            1700,
            false,
        )
        .await
        .expect_err("second denial must conflict"),
    ] {
        assert!(
            matches!(error, qid_core::error::QidError::Conflict { .. }),
            "decision after denial returned {error:?}"
        );
    }

    let concurrent = BackchannelAuthenticationGrant {
        auth_req_id_hash: "auth-req-decision-race".into(),
        ..pending.clone()
    };
    repo.store_backchannel_authentication_grant(&concurrent)
        .await
        .expect("store concurrent pending backchannel grant");
    let barrier = Arc::new(Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let second_barrier = Arc::clone(&barrier);
    let (approval, denial) = tokio::join!(
        async {
            first_barrier.wait().await;
            repo.decide_backchannel_authentication_grant(
                &concurrent.auth_req_id_hash,
                "backchannel-approval-first",
                2100,
                true,
            )
            .await
        },
        async {
            second_barrier.wait().await;
            repo.decide_backchannel_authentication_grant(
                &concurrent.auth_req_id_hash,
                "backchannel-approval-first",
                2200,
                false,
            )
            .await
        },
    );
    let approved = match (approval, denial) {
        (Ok(token), Err(error)) => {
            assert_eq!(
                token,
                Some(ClientNotificationToken::new(
                    "ciba-notification-secret".into()
                ))
            );
            assert!(matches!(error, qid_core::error::QidError::Conflict { .. }));
            true
        }
        (Err(error), Ok(token)) => {
            assert!(matches!(error, qid_core::error::QidError::Conflict { .. }));
            assert_eq!(
                token,
                Some(ClientNotificationToken::new(
                    "ciba-notification-secret".into()
                ))
            );
            false
        }
        (approval, denial) => {
            panic!(
                "expected exactly one overlapping grant decision to win: {approval:?} vs {denial:?}"
            )
        }
    };
    let stored = repo
        .get_backchannel_authentication_grant(&concurrent.auth_req_id_hash)
        .await
        .expect("get concurrently decided backchannel grant")
        .expect("concurrently decided backchannel grant missing");
    assert_eq!(stored.approved_at.is_some(), approved);
    assert_eq!(stored.denied_at.is_some(), !approved);
    assert_eq!(stored.client_notification_token, None);

    // Expired at the decision instant: refused and left pending.
    let expired = BackchannelAuthenticationGrant {
        auth_req_id_hash: "auth-req-approval-expired".into(),
        expires_at: 1000,
        ..pending.clone()
    };
    repo.store_backchannel_authentication_grant(&expired)
        .await
        .expect("store expired backchannel grant");
    let error = repo
        .decide_backchannel_authentication_grant(
            &expired.auth_req_id_hash,
            "backchannel-approval-first",
            1200,
            true,
        )
        .await
        .expect_err("expired grant must not approve");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "expired grant approval returned {error:?}"
    );
    let stored = repo
        .get_backchannel_authentication_grant(&expired.auth_req_id_hash)
        .await
        .expect("get expired backchannel grant")
        .expect("expired backchannel grant missing");
    assert_eq!(stored.approved_at, None);
    let error = repo
        .decide_backchannel_authentication_grant(
            &expired.auth_req_id_hash,
            "backchannel-approval-first",
            1200,
            false,
        )
        .await
        .expect_err("expired grant must not deny");
    assert!(matches!(error, qid_core::error::QidError::Conflict { .. }));

    // Consumed grants stay consumed and unchanged by a late approval or denial.
    let consumable = BackchannelAuthenticationGrant {
        auth_req_id_hash: "auth-req-approval-consumed".into(),
        ..pending.clone()
    };
    repo.store_backchannel_authentication_grant(&consumable)
        .await
        .expect("store consumable backchannel grant");
    let key = qid_storage::GrantKey::Backchannel(consumable.auth_req_id_hash.clone());
    assert!(matches!(
        repo.consume_approved_grant(key.clone(), "backchannel-approval-first", 1100)
            .await,
        Err(qid_core::QidError::Unauthorized { .. })
    ));
    repo.decide_backchannel_authentication_grant(
        &consumable.auth_req_id_hash,
        "backchannel-approval-first",
        1100,
        true,
    )
    .await
    .unwrap();
    repo.consume_approved_grant(key, "backchannel-approval-first", 1101)
        .await
        .unwrap();
    let error = repo
        .decide_backchannel_authentication_grant(
            &consumable.auth_req_id_hash,
            "backchannel-approval-first",
            1200,
            true,
        )
        .await
        .expect_err("consumed grant must not approve");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "consumed grant approval returned {error:?}"
    );
    let error = repo
        .decide_backchannel_authentication_grant(
            &consumable.auth_req_id_hash,
            "backchannel-approval-first",
            1300,
            false,
        )
        .await
        .expect_err("consumed grant must not deny");
    assert!(matches!(error, qid_core::error::QidError::Conflict { .. }));

    // An unknown grant is still NotFound, not a conflict.
    let error = repo
        .decide_backchannel_authentication_grant(
            "auth-req-approval-unknown",
            "backchannel-approval-first",
            1200,
            true,
        )
        .await
        .expect_err("unknown grant must not approve");
    assert!(
        matches!(error, qid_core::error::QidError::NotFound { .. }),
        "unknown grant approval returned {error:?}"
    );
}

/// Expired CIBA grants, including their notification credentials, are removed
/// in bounded expiry order; live grants and credentials remain unchanged.
pub async fn assert_backchannel_authentication_grant_expiry_cleanup<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    let realm = RealmId("realm-backchannel-cleanup-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-backchannel-cleanup-contract".to_string()),
        &realm,
        "https://backchannel-cleanup-contract.example.com",
        None,
    )
    .await
    .expect("create backchannel cleanup realm failed");
    repo.create_client(&sample_cross_realm_client(
        "backchannel-cleanup-client",
        "realm-backchannel-cleanup-contract",
        "backchannel-cleanup-client",
    ))
    .await
    .unwrap();
    let grant = |hash: &str, expires_at| BackchannelAuthenticationGrant {
        auth_req_id_hash: hash.into(),
        client_id: "backchannel-cleanup-client".into(),
        client_registration_id: Some("backchannel-cleanup-client".into()),
        realm_id: "realm-backchannel-cleanup-contract".into(),
        login_hint: "user@example.com".into(),
        binding_message: None,
        client_notification_token: Some(ClientNotificationToken::new(format!(
            "notification-{hash}"
        ))),
        scopes: vec!["openid".into()],
        resource: Vec::new(),
        audience: Vec::new(),
        user_id: None,
        expires_at,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    let oldest = grant("backchannel-cleanup-old", 99);
    let newer = grant("backchannel-cleanup-new", 100);
    let live = grant("backchannel-cleanup-live", 101);
    for row in [&oldest, &newer, &live] {
        repo.store_backchannel_authentication_grant(row)
            .await
            .expect("store backchannel cleanup grant");
    }
    assert_eq!(
        repo.cleanup_expired_backchannel_authentication_grants(100, 0)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_backchannel_authentication_grants(100, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_backchannel_authentication_grant(&oldest.auth_req_id_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_backchannel_authentication_grant(&newer.auth_req_id_hash)
            .await
            .unwrap()
            .is_some()
    );
    let live_stored = repo
        .get_backchannel_authentication_grant(&live.auth_req_id_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        live_stored.client_notification_token,
        live.client_notification_token
    );
    assert_eq!(
        repo.cleanup_expired_backchannel_authentication_grants(100, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_backchannel_authentication_grant(&newer.auth_req_id_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        repo.cleanup_expired_backchannel_authentication_grants(101, 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        repo.get_backchannel_authentication_grant(&live.auth_req_id_hash)
            .await
            .unwrap()
            .is_none()
    );
}
