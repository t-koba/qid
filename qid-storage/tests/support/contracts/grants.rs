//! Grant contracts: PAR requests, device authorization grants and backchannel authentication grants.

use qid_core::error::QidError;
use qid_core::models::{
    BackchannelAuthenticationGrant, DeviceAuthorizationGrant, ParRequest, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;
use qid_storage::prelude::*;
use std::sync::Arc;
use tokio::sync::Barrier;

pub async fn assert_par_request_consumption<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-consumption".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-consumption",
        "realm-par-consumption",
        "client-par-consumption",
    ))
    .await
    .unwrap();
    let mut expected = ParRequest {
        client_registration_id: Some("client-par-consumption".into()),
        request_uri: "urn:par:consumption-contract".into(),
        client_id: "client-par-consumption".into(),
        realm_id: "realm-par-consumption".into(),
        params_json: serde_json::json!({"scope": "read", "state": "preserved"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    let error = repo
        .mark_par_request_used(&expected.request_uri)
        .await
        .expect_err("missing PAR request must return NotFound");
    assert!(matches!(
        error,
        QidError::NotFound { resource }
            if resource == format!("PAR request {}", expected.request_uri)
    ));
    assert!(
        repo.get_par_request(&expected.request_uri)
            .await
            .unwrap()
            .is_none()
    );

    repo.store_par_request(&expected).await.unwrap();
    repo.mark_par_request_used(&expected.request_uri)
        .await
        .expect("first consumption must succeed");
    expected.used = true;
    let consumed = repo
        .get_par_request(&expected.request_uri)
        .await
        .unwrap()
        .expect("consumed PAR request must remain stored");
    assert_eq!(
        serde_json::to_value(&consumed).unwrap(),
        serde_json::to_value(&expected).unwrap(),
        "first consumption must change only used"
    );

    let error = repo
        .mark_par_request_used(&expected.request_uri)
        .await
        .expect_err("replay must conflict");
    assert!(matches!(
        error,
        QidError::Conflict { message } if message == "PAR request already consumed"
    ));
    let after_replay = repo.get_par_request(&expected.request_uri).await.unwrap();
    assert_eq!(
        serde_json::to_value(&after_replay).unwrap(),
        serde_json::to_value(Some(&consumed)).unwrap(),
        "replay must preserve the entire incumbent"
    );
}

pub async fn assert_par_request_identity_conflict<R>(repo: &R)
where
    R: ClientRepository + RealmRepository + TokenRepository,
{
    repo.create_realm(
        &"tenant".into(),
        &"realm-par-contract".into(),
        "https://fixture.example.com",
        None,
    )
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-par-contract",
        "realm-par-contract",
        "client-par-contract",
    ))
    .await
    .unwrap();
    let initial = ParRequest {
        client_registration_id: Some("client-par-contract".into()),
        request_uri: "urn:par:identity-contract".into(),
        client_id: "client-par-contract".into(),
        realm_id: "realm-par-contract".into(),
        params_json: serde_json::json!({"scope": "read"}),
        expires_at: 3000,
        used: false,
        created_at: 1,
    };
    repo.store_par_request(&initial)
        .await
        .expect("store initial PAR request");
    repo.mark_par_request_used(&initial.request_uri)
        .await
        .expect("consume initial PAR request");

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
    let duplicate = ParRequest {
        client_registration_id: Some("other-client".into()),
        request_uri: initial.request_uri.clone(),
        client_id: "other-client".into(),
        realm_id: "other-realm".into(),
        params_json: serde_json::json!({"scope": "admin"}),
        expires_at: 4000,
        used: false,
        created_at: 2,
    };
    let error = repo
        .store_par_request(&duplicate)
        .await
        .expect_err("duplicate request URI must conflict");
    assert!(
        matches!(error, qid_core::error::QidError::Conflict { .. }),
        "duplicate PAR request URI returned {error:?}"
    );

    let stored = repo
        .get_par_request(&initial.request_uri)
        .await
        .expect("get incumbent PAR request")
        .expect("incumbent PAR request missing");
    assert_eq!(stored.request_uri, initial.request_uri);
    assert_eq!(stored.client_id, initial.client_id);
    assert_eq!(stored.realm_id, initial.realm_id);
    assert_eq!(stored.params_json, initial.params_json);
    assert_eq!(stored.expires_at, initial.expires_at);
    assert_eq!(stored.created_at, initial.created_at);
    assert!(stored.used, "duplicate reset the consumed PAR request");
}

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
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&incumbent)
        .await
        .expect("store initial device grant");
    repo.record_device_authorization_poll(&incumbent.device_code_hash, 1100, 10)
        .await
        .expect("poll initial device grant");
    repo.approve_device_authorization_grant(&incumbent.user_code, "user-device-contract", 1200)
        .await
        .expect("approve initial device grant");
    repo.consume_device_authorization_grant(&incumbent.device_code_hash)
        .await
        .expect("consume initial device grant");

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

/// A device authorization grant is approved once: a second approval from a
/// different user conflicts and leaves the first approver and user code intact.
pub async fn assert_device_authorization_grant_approval_is_one_time<R>(repo: &R)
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
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&grant)
        .await
        .expect("store pending device grant");

    repo.approve_device_authorization_grant(&grant.user_code, "device-approval-first", 1200)
        .await
        .expect("first approval must succeed");
    let error = repo
        .approve_device_authorization_grant(&grant.user_code, "device-approval-second", 1300)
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
    assert!(!stored.consumed);

    // A second, still-pending grant is approved by two users at the same
    // time. The barrier releases both futures before either reaches the
    // repository, so an atomic one-time approval must still yield one winner
    // and one conflict regardless of which future is polled first.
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
            repo.approve_device_authorization_grant(
                &concurrent_grant.user_code,
                "device-approval-first",
                2200,
            )
            .await
        },
        async {
            second_barrier.wait().await;
            repo.approve_device_authorization_grant(
                &concurrent_grant.user_code,
                "device-approval-second",
                2300,
            )
            .await
        },
    );
    let (winner, loser) = match (first, second) {
        (Ok(()), Err(error)) => (("device-approval-first", 2200), error),
        (Err(error), Ok(())) => (("device-approval-second", 2300), error),
        (first, second) => {
            panic!("expected exactly one overlapping approval to win: {first:?} vs {second:?}")
        }
    };
    assert!(
        matches!(loser, QidError::Conflict { .. }),
        "losing overlapping approval returned {loser:?}"
    );
    let stored = repo
        .get_device_authorization_grant_by_user_code(&concurrent_grant.user_code)
        .await
        .expect("get concurrently approved device grant")
        .expect("concurrently approved device grant missing");
    assert_eq!(stored.device_code_hash, concurrent_grant.device_code_hash);
    assert_eq!(stored.user_code, concurrent_grant.user_code);
    assert_eq!(stored.user_id.as_deref(), Some(winner.0));
    assert_eq!(stored.approved_at, Some(winner.1));
    assert!(!stored.consumed);

    let error = repo
        .approve_device_authorization_grant(
            "DEVICE-APPROVAL-UNKNOWN",
            "device-approval-second",
            1400,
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
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_device_authorization_grant(&expired)
        .await
        .expect("store expired grant");
    let error = repo
        .approve_device_authorization_grant(&expired.user_code, "device-liveness-user", 1200)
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
    repo.consume_device_authorization_grant(&consumed.device_code_hash)
        .await
        .expect("consume grant");
    let error = repo
        .approve_device_authorization_grant(&consumed.user_code, "device-liveness-user", 1200)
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
        .approve_device_authorization_grant(&orphan.user_code, "device-liveness-user", 1200)
        .await
        .expect_err("orphaned grant must not approve");
    assert!(
        matches!(error, QidError::Conflict { .. }),
        "orphaned grant approval returned {error:?}"
    );
}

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
        user_id: None,
        expires_at: 3000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1,
    };
    repo.store_backchannel_authentication_grant(&incumbent)
        .await
        .expect("store initial backchannel grant");
    repo.record_backchannel_authentication_poll(&incumbent.auth_req_id_hash, 1100, 10)
        .await
        .expect("poll initial backchannel grant");
    repo.approve_backchannel_authentication_grant(
        &incumbent.auth_req_id_hash,
        "user-backchannel-contract",
        1200,
    )
    .await
    .expect("approve initial backchannel grant");
    repo.consume_backchannel_authentication_grant(&incumbent.auth_req_id_hash)
        .await
        .expect("consume initial backchannel grant");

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
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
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
