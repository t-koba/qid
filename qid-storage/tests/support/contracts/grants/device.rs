use super::*;
use qid_core::error::QidError;
use qid_core::models::{DeviceAuthorizationGrant, User};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use std::sync::Arc;
use tokio::sync::Barrier;

/// The create-only contract of a device authorization grant: the device code
/// hash names one grant and the user code names one grant globally, so a
/// second grant that carries either is refused with `Conflict` and the
/// incumbent keeps its owner, payload and lifecycle state.
pub async fn assert_device_authorization_grant_create_only<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-device-contract".to_string()),
        &realm,
        "https://device-contract.example.com",
        Some("Device Contract Realm"),
    )
    .await
    .expect("create device contract realm failed");
    let approver = User {
        id: "user-device-contract".to_string(),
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
        .expect("create device contract user failed");

    repo.create_client(&sample_cross_realm_client(
        "client-device-contract",
        "realm-device-contract",
        "client-device-contract",
    ))
    .await
    .unwrap();
    let incumbent = DeviceAuthorizationGrant {
        client_registration_id: Some("client-device-contract".into()),
        resource: vec!["https://api.example.com/device".into()],
        audience: vec!["api://device".into()],
        device_code_hash: "device-code-contract".into(),
        user_code: "DEVICE-CONTRACT".into(),
        client_id: "client-device-contract".into(),
        realm_id: "realm-device-contract".into(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&incumbent)
        .await
        .expect("store initial device grant");
    let target = qid_storage::GrantKey::Device(incumbent.device_code_hash.clone());
    assert_poll_pacing(repo, target.clone()).await;
    repo.decide_device_authorization_grant(
        &incumbent.device_code_hash,
        &incumbent.user_code,
        "user-device-contract",
        1200,
        true,
    )
    .await
    .expect("approve initial device grant");
    // A delayed poll after approval must leave the recorded pacing unchanged.
    repo.record_pending_poll(target.clone(), 1201)
        .await
        .unwrap();
    assert_approved_redemption(repo, target, "user-device-contract").await;

    // A second grant for the same device code hash is refused, even with a
    // changed owner and payload and reset lifecycle fields.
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
    let duplicate_hash = DeviceAuthorizationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: incumbent.device_code_hash.clone(),
        user_code: "DEVICE-OTHER".into(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    let error = repo
        .store_device_authorization_grant(&duplicate_hash)
        .await
        .expect_err("duplicate device code hash must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate device code hash returned {error:?}"
    );
    let stored = repo
        .get_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("get incumbent device grant")
        .expect("incumbent device grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.user_code, incumbent.user_code);
    assert_eq!(stored.scopes, incumbent.scopes);
    assert_eq!(stored.resource, incumbent.resource);
    assert_eq!(stored.audience, incumbent.audience);
    assert_eq!(stored.user_id.as_deref(), Some("user-device-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(stored.consumed, "duplicate reset the consumed device grant");
    assert_eq!(stored.last_poll_at, Some(1100));
    assert_eq!(stored.poll_interval_seconds, 10);

    // A second grant that carries the incumbent user code under a distinct
    // hash is refused, and the new hash stays absent.
    let duplicate_code = DeviceAuthorizationGrant {
        client_registration_id: Some("other-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-code-contract-other".into(),
        user_code: incumbent.user_code.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        scopes: vec!["admin".to_string()],
        user_id: None,
        expires_at: 4000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    let error = repo
        .store_device_authorization_grant(&duplicate_code)
        .await
        .expect_err("duplicate user code must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate user code returned {error:?}"
    );
    assert!(
        repo.get_device_authorization_grant(&duplicate_code.device_code_hash)
            .await
            .expect("get duplicate user-code hash")
            .is_none(),
        "the refused user-code grant must stay absent"
    );
    let stored = repo
        .get_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("get incumbent device grant")
        .expect("incumbent device grant missing");
    assert_eq!(stored.realm_id, incumbent.realm_id);
    assert_eq!(stored.client_id, incumbent.client_id);
    assert_eq!(stored.user_code, incumbent.user_code);
    assert_eq!(stored.user_id.as_deref(), Some("user-device-contract"));
    assert_eq!(stored.approved_at, Some(1200));
    assert!(stored.consumed, "duplicate reset the consumed device grant");
    assert_eq!(stored.last_poll_at, Some(1100));
}

/// Device approval and denial are one-shot decisions: neither can replace the
/// other, including when both race for a pending grant.
pub async fn assert_device_authorization_grant_decision_is_one_time<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-approval-contract".to_string());
    repo.create_realm(
        &TenantId("tenant-device-approval-contract".to_string()),
        &realm,
        "https://device-approval-contract.example.com",
        None,
    )
    .await
    .expect("create device approval contract realm failed");
    for (id, email) in [
        ("device-approval-first", "device-approval-first@example.com"),
        (
            "device-approval-second",
            "device-approval-second@example.com",
        ),
    ] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: realm.0.clone(),
            email: Some(email.to_string()),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .expect("create device approval contract user failed");
    }
    repo.create_client(&sample_cross_realm_client(
        "device-approval-contract-client",
        realm.as_str(),
        "device-approval-contract-client",
    ))
    .await
    .unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-approval-contract-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-approval-contract-hash".into(),
        user_code: "DEVICE-APPROVAL-CONTRACT".into(),
        client_id: "device-approval-contract-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&grant)
        .await
        .expect("store pending device grant");

    for (hash, code) in [
        ("previous-grant", grant.user_code.as_str()),
        (grant.device_code_hash.as_str(), "other-code"),
    ] {
        assert!(matches!(
            repo.decide_device_authorization_grant(
                hash,
                code,
                "device-approval-first",
                1199,
                false
            )
            .await,
            Err(QidError::NotFound { .. })
        ));
    }
    repo.decide_device_authorization_grant(
        &grant.device_code_hash,
        &grant.user_code,
        "device-approval-first",
        1200,
        true,
    )
    .await
    .expect("first approval must succeed");
    let error = repo
        .decide_device_authorization_grant(
            &grant.device_code_hash,
            &grant.user_code,
            "device-approval-second",
            1300,
            true,
        )
        .await
        .expect_err("second approval must conflict");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "second approval returned {error:?}"
    );
    let stored = repo
        .get_device_authorization_grant_by_user_code(&grant.user_code)
        .await
        .expect("get approved device grant")
        .expect("approved device grant missing");
    assert_eq!(stored.device_code_hash, grant.device_code_hash);
    assert_eq!(stored.user_code, grant.user_code);
    assert_eq!(stored.user_id.as_deref(), Some("device-approval-first"));
    assert_eq!(stored.approved_at, Some(1200));
    assert_eq!(stored.denied_at, None);
    assert!(!stored.consumed);

    let denial_grant = DeviceAuthorizationGrant {
        device_code_hash: "device-denial-contract-hash".into(),
        user_code: "DEVICE-DENIAL-CONTRACT".into(),
        ..grant.clone()
    };
    repo.store_device_authorization_grant(&denial_grant)
        .await
        .expect("store pending device denial grant");
    repo.decide_device_authorization_grant(
        &denial_grant.device_code_hash,
        &denial_grant.user_code,
        "device-approval-first",
        1500,
        false,
    )
    .await
    .expect("first denial must succeed");
    let denied = repo
        .get_device_authorization_grant_by_user_code(&denial_grant.user_code)
        .await
        .expect("get denied device grant")
        .expect("denied device grant missing");
    assert_eq!(denied.user_id.as_deref(), Some("device-approval-first"));
    assert_eq!(denied.approved_at, None);
    assert_eq!(denied.denied_at, Some(1500));
    for error in [
        repo.decide_device_authorization_grant(
            &denial_grant.device_code_hash,
            &denial_grant.user_code,
            "device-approval-second",
            1600,
            true,
        )
        .await
        .expect_err("approval after denial must conflict"),
        repo.decide_device_authorization_grant(
            &denial_grant.device_code_hash,
            &denial_grant.user_code,
            "device-approval-second",
            1700,
            false,
        )
        .await
        .expect_err("second denial must conflict"),
    ] {
        assert!(
            matches!(error, QidError::Conflict { .. }),
            "decision after denial returned {error:?}"
        );
    }

    // Competing approval and denial of a pending grant must have exactly one
    // winner, regardless of which future reaches the atomic repository write first.
    let concurrent_grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-approval-contract-client".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-approval-contract-concurrent-hash".into(),
        user_code: "DEVICE-APPROVAL-CONCURRENT-CONTRACT".into(),
        client_id: "device-approval-contract-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec!["read".to_string()],
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 2,
    };
    repo.store_device_authorization_grant(&concurrent_grant)
        .await
        .expect("store concurrent pending device grant");
    let barrier = Arc::new(Barrier::new(2));
    let first_barrier = Arc::clone(&barrier);
    let second_barrier = Arc::clone(&barrier);
    let (first, second) = tokio::join!(
        async {
            first_barrier.wait().await;
            repo.decide_device_authorization_grant(
                &concurrent_grant.device_code_hash,
                &concurrent_grant.user_code,
                "device-approval-first",
                2200,
                true,
            )
            .await
        },
        async {
            second_barrier.wait().await;
            repo.decide_device_authorization_grant(
                &concurrent_grant.device_code_hash,
                &concurrent_grant.user_code,
                "device-approval-second",
                2300,
                false,
            )
            .await
        },
    );
    let (winner, loser) = match (first, second) {
        (Ok(()), Err(error)) => (("device-approval-first", 2200, true), error),
        (Err(error), Ok(())) => (("device-approval-second", 2300, false), error),
        (first, second) => {
            panic!(
                "expected exactly one overlapping grant decision to win: {first:?} vs {second:?}"
            )
        }
    };
    assert!(
        matches!(loser, QidError::Conflict { .. }),
        "losing overlapping decision returned {loser:?}"
    );
    let stored = repo
        .get_device_authorization_grant_by_user_code(&concurrent_grant.user_code)
        .await
        .expect("get concurrently approved device grant")
        .expect("concurrently approved device grant missing");
    assert_eq!(stored.device_code_hash, concurrent_grant.device_code_hash);
    assert_eq!(stored.user_code, concurrent_grant.user_code);
    assert_eq!(stored.user_id.as_deref(), Some(winner.0));
    assert_eq!(stored.approved_at, winner.2.then_some(winner.1));
    assert_eq!(stored.denied_at, (!winner.2).then_some(winner.1));
    assert!(!stored.consumed);

    let error = repo
        .decide_device_authorization_grant(
            "DEVICE-APPROVAL-UNKNOWN",
            "DEVICE-APPROVAL-UNKNOWN",
            "device-approval-second",
            1400,
            true,
        )
        .await
        .expect_err("approval of an unknown user code must fail");
    assert!(
        matches!(error, QidError::NotFound { .. }),
        "unknown user code returned {error:?}"
    );
}

/// Approval is live-only: a consumed, expired or registration-orphaned
/// device grant refuses with `Conflict` and keeps its pending state.
pub async fn assert_device_authorization_grant_approval_requires_live_grant<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + UserRepository + TokenRepository,
{
    let realm = RealmId("realm-device-approval-liveness".to_string());
    repo.create_realm(
        &TenantId("tenant-device-approval-liveness".to_string()),
        &realm,
        "https://device-approval-liveness.example.com",
        None,
    )
    .await
    .expect("create liveness realm failed");
    repo.create_user(&User {
        id: "device-liveness-user".to_string(),
        realm_id: realm.0.clone(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("create liveness user failed");
    repo.create_client(&sample_cross_realm_client(
        "device-liveness-reg",
        realm.as_str(),
        "device-liveness-client",
    ))
    .await
    .unwrap();
    // Expired grant: expiry is checked against the approval instant.
    let expired = DeviceAuthorizationGrant {
        client_registration_id: Some("device-liveness-reg".into()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-liveness-expired-hash".into(),
        user_code: "DEVICE-LIVENESS-EXPIRED".into(),
        client_id: "device-liveness-client".into(),
        realm_id: realm.0.clone(),
        scopes: vec![],
        user_id: None,
        expires_at: 1000,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&expired)
        .await
        .expect("store expired grant");
    let error = repo
        .decide_device_authorization_grant(
            &expired.device_code_hash,
            &expired.user_code,
            "device-liveness-user",
            1200,
            true,
        )
        .await
        .expect_err("expired grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "expired grant approval returned {error:?}"
    );
    // Consumed grant: the deletion sweep leaves rows consumed for audit.
    let consumed = DeviceAuthorizationGrant {
        device_code_hash: "device-liveness-consumed-hash".into(),
        user_code: "DEVICE-LIVENESS-CONSUMED".into(),
        expires_at: 3000,
        created_at: 1,
        ..expired.clone()
    };
    repo.store_device_authorization_grant(&consumed)
        .await
        .expect("store consumable grant");
    let key = qid_storage::GrantKey::Device(consumed.device_code_hash.clone());
    assert!(matches!(
        repo.consume_approved_grant(key.clone(), "device-liveness-user", 1100)
            .await,
        Err(qid_core::QidError::Unauthorized { .. })
    ));
    repo.decide_device_authorization_grant(
        &consumed.device_code_hash,
        &consumed.user_code,
        "device-liveness-user",
        1100,
        true,
    )
    .await
    .unwrap();
    repo.consume_approved_grant(key, "device-liveness-user", 1101)
        .await
        .unwrap();
    let error = repo
        .decide_device_authorization_grant(
            &consumed.device_code_hash,
            &consumed.user_code,
            "device-liveness-user",
            1200,
            true,
        )
        .await
        .expect_err("consumed grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "consumed grant approval returned {error:?}"
    );
    // Orphaned registration: deleting the client sweeps the grant, so the
    // surviving row is both consumed and unbound; approval must refuse.
    let orphan = DeviceAuthorizationGrant {
        device_code_hash: "device-liveness-orphan-hash".into(),
        user_code: "DEVICE-LIVENESS-ORPHAN".into(),
        expires_at: 3000,
        created_at: 1,
        ..expired.clone()
    };
    repo.store_device_authorization_grant(&orphan)
        .await
        .expect("store orphanable grant");
    repo.delete_client(&realm, "device-liveness-reg")
        .await
        .expect("delete client");
    let error = repo
        .decide_device_authorization_grant(
            &orphan.device_code_hash,
            &orphan.user_code,
            "device-liveness-user",
            1200,
            true,
        )
        .await
        .expect_err("orphaned grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "orphaned grant approval returned {error:?}"
    );
    // Unregistered grant: a pending, live grant with no client registration
    // refuses as an unregistered client, not as an already-approved grant.
    let unregistered = DeviceAuthorizationGrant {
        device_code_hash: "device-liveness-unregistered-hash".into(),
        user_code: "DEVICE-LIVENESS-UNREGISTERED".into(),
        client_registration_id: None,
        expires_at: 3000,
        created_at: 1,
        ..expired.clone()
    };
    repo.store_device_authorization_grant(&unregistered)
        .await
        .expect("store unregistered grant");
    let error = repo
        .decide_device_authorization_grant(
            &unregistered.device_code_hash,
            &unregistered.user_code,
            "device-liveness-user",
            1200,
            true,
        )
        .await
        .expect_err("unregistered grant must not approve");
    match error {
        QidError::Conflict { message } => assert!(
            message.contains("is not registered"),
            "unregistered grant approval returned {message:?}"
        ),
        other => panic!("unregistered grant approval returned {other:?}"),
    }
    let stored = repo
        .get_device_authorization_grant_by_user_code(&unregistered.user_code)
        .await
        .expect("get unregistered device grant")
        .expect("unregistered device grant missing");
    assert!(stored.user_id.is_none() && stored.approved_at.is_none() && !stored.consumed);
}

/// Expiry cleanup removes the oldest rows in bounded batches and leaves live
/// device authorization grants untouched.
pub async fn assert_device_authorization_grant_expiry_cleanup<R>(repo: &R)
where
    R: TokenRepository,
{
    let grant = |hash: &str, code: &str, expires_at| DeviceAuthorizationGrant {
        client_registration_id: None,
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: hash.into(),
        user_code: code.into(),
        client_id: "device-cleanup-client".into(),
        realm_id: "realm-device-cleanup".into(),
        scopes: Vec::new(),
        user_id: None,
        expires_at,
        approved_at: None,
        denied_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    let expired_old = grant("device-expired-old", "DEVICE-EXPIRED-OLD", 99);
    let expired_new = grant("device-expired-new", "DEVICE-EXPIRED-NEW", 100);
    let live = grant("device-live", "DEVICE-LIVE", 101);
    for row in [&expired_old, &expired_new, &live] {
        repo.store_device_authorization_grant(row)
            .await
            .expect("store device grant");
    }

    assert_eq!(
        repo.cleanup_expired_device_authorization_grants(100, 0)
            .await
            .expect("zero-limit cleanup"),
        0
    );
    assert_eq!(
        repo.cleanup_expired_device_authorization_grants(100, 1)
            .await
            .expect("first bounded cleanup"),
        1
    );
    assert!(
        repo.get_device_authorization_grant(&expired_old.device_code_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_device_authorization_grant(&expired_new.device_code_hash)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.get_device_authorization_grant(&live.device_code_hash)
            .await
            .unwrap()
            .is_some()
    );

    assert_eq!(
        repo.cleanup_expired_device_authorization_grants(100, 1)
            .await
            .expect("second bounded cleanup"),
        1
    );
    assert!(
        repo.get_device_authorization_grant(&expired_new.device_code_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_device_authorization_grant(&live.device_code_hash)
            .await
            .unwrap()
            .is_some()
    );
}
