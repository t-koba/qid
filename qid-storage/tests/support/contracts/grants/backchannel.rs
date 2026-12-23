use super::*;
use qid_core::models::{BackchannelAuthenticationGrant, User};
use qid_core::tenant::{RealmId, TenantId};
use qid_core::test_helpers::sample_cross_realm_client;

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
