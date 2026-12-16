//! Owner-bound identity contracts: users, workloads, service accounts, devices, FedCM and realms.

use qid_core::models::{
    Device, FedCmIdentity, ServiceAccount, User, WorkloadCertificate, WorkloadIdentity,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::prelude::*;

/// The owner-bound contract of a user: a record ID names one user and an
/// email names one user inside a realm, so a second user that carries
/// either is refused and the incumbent is left unchanged.
pub async fn assert_user_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository,
{
    let realm = RealmId("realm-user-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity".to_string()),
        &realm,
        "https://user-identity.example.com",
        Some("User Identity Realm"),
    )
    .await
    .expect("create user identity realm failed");
    let other_realm = RealmId("realm-user-identity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-user-identity-other".to_string()),
        &other_realm,
        "https://user-identity-other.example.com",
        Some("Other User Identity Realm"),
    )
    .await
    .expect("create other user identity realm failed");

    let user = User {
        id: "user-identity-alice".to_string(),
        realm_id: realm.0.clone(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.expect("create user failed");

    // A second user that carries the email in the realm is refused.
    let duplicate_email = User {
        id: "user-identity-alice-duplicate".to_string(),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_email)
        .await
        .expect_err("a second user for one email in a realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one email in a realm must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );
    assert_eq!(stored.display_name, user.display_name);
    assert_eq!(stored.realm_id, user.realm_id);

    // A second user that carries the record ID is refused.
    let duplicate_id = User {
        id: user.id.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&duplicate_id)
        .await
        .expect_err("a second user for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second user for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // The same email in another realm names another user, so it is allowed.
    let other = User {
        id: "user-identity-other-alice".to_string(),
        realm_id: other_realm.0.clone(),
        ..user.clone()
    };
    repo.create_user(&other)
        .await
        .expect("the same email in another realm must be allowed");

    // A user ID is global, so an ID another realm holds is refused too.
    let foreign_id = User {
        id: user.id.clone(),
        realm_id: other_realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    let err = repo
        .create_user(&foreign_id)
        .await
        .expect_err("a user ID another realm holds must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a user ID another realm holds must be a conflict, got: {}",
        err.message()
    );

    // NULL email values do not collide, but the primary key still does.
    for id in ["user-no-email-a", "user-no-email-b"] {
        let anonymous = User {
            id: id.to_string(),
            email: None,
            ..user.clone()
        };
        repo.create_user(&anonymous)
            .await
            .expect("NULL emails may repeat");
        let err = repo
            .create_user(&anonymous)
            .await
            .expect_err("IDs may not repeat");
        assert!(
            matches!(err, qid_core::error::QidError::Conflict { message }
            if message == format!("user record ID {id} already exists"))
        );
    }

    // The update path holds the same rule: a user of the realm may not
    // take an email another user of that realm already holds, and both
    // incumbents are left unchanged.
    let bob = User {
        id: "user-identity-bob".to_string(),
        realm_id: realm.0.clone(),
        email: Some("bob@example.com".to_string()),
        ..user.clone()
    };
    repo.create_user(&bob).await.expect("create user failed");
    let mut renamed = bob.clone();
    renamed.email = Some("alice@example.com".to_string());
    let err = repo
        .update_user(&renamed, None)
        .await
        .expect_err("an update that takes another user's email must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "an update that takes another user's email must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_user_by_id(&bob.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(stored.email, bob.email, "the refusal changed the incumbent");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the incumbent user must still exist");
    assert_eq!(
        stored.email, user.email,
        "the refusal changed the incumbent"
    );

    // A user may keep its own email.
    let mut unchanged = user.clone();
    unchanged.display_name = Some("Alice (renamed)".to_string());
    repo.update_user(&unchanged, None)
        .await
        .expect("a user keeping its own email must be allowed");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.email, user.email);
    assert_eq!(stored.display_name, unchanged.display_name);

    // The owner (realm) of a user does not change on update: an input that
    // names another realm is ignored, and the stored realm is unchanged.
    let mut moved = user.clone();
    moved.realm_id = other_realm.0.clone();
    moved.display_name = Some("moved".to_string());
    repo.update_user(&moved, None)
        .await
        .expect("an update may not change the owner, but must still apply");
    let stored = repo
        .get_user_by_id(&user.id)
        .await
        .expect("get user by id failed")
        .expect("the user must still exist");
    assert_eq!(stored.realm_id, user.realm_id, "update changed the owner");
}

pub async fn assert_workload_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + WorkloadRepository,
{
    let realm = RealmId("realm-workload-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-identity".to_string()),
        &realm,
        "https://workload-identity.example.com",
        Some("Workload Identity Realm"),
    )
    .await
    .expect("create workload identity realm failed");
    let other_realm = RealmId("realm-workload-identity-other".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-identity-other".to_string()),
        &other_realm,
        "https://workload-identity-other.example.com",
        Some("Other Workload Identity Realm"),
    )
    .await
    .expect("create other workload identity realm failed");

    let identity = WorkloadIdentity {
        id: "workload-identity-api".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/identity-api".to_string(),
        description: Some("API workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-api"}),
    };
    repo.create_workload_identity(&identity)
        .await
        .expect("create workload identity failed");

    // A second identity for one SPIFFE ID in one realm is refused.
    let duplicate_spiffe = WorkloadIdentity {
        id: "workload-identity-api-duplicate".to_string(),
        ..identity.clone()
    };
    let err = repo
        .create_workload_identity(&duplicate_spiffe)
        .await
        .expect_err("a second identity for one SPIFFE ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::BadRequest { .. }),
        "a second identity for one SPIFFE ID must be a bad request, got: {}",
        err.message()
    );
    assert!(
        err.message()
            .contains("SPIFFE identity already registered in this realm"),
        "the refused registration must name the registered SPIFFE ID, got: {}",
        err.message()
    );
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(
        listed.len(),
        1,
        "the refused registration changed the realm identities"
    );
    assert_eq!(listed[0].id, identity.id);

    // An identity ID that belongs to another realm's identity is a conflict.
    let collision = WorkloadIdentity {
        id: identity.id.clone(),
        realm_id: other_realm.0.clone(),
        spiffe_id: "spiffe://other.example/workload/worker".to_string(),
        description: Some("Other workload".to_string()),
        trust_domain: "other.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-other"}),
    };
    let err = repo
        .create_workload_identity(&collision)
        .await
        .expect_err("an identity ID of another realm must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "an identity ID of another realm must be a conflict, got: {}",
        err.message()
    );
    assert!(
        err.message()
            .contains("workload identity ID belongs to another identity"),
        "the refused collision must name the owner of the ID, got: {}",
        err.message()
    );
    assert!(
        repo.list_workload_identities(&other_realm)
            .await
            .expect("list other realm workload identities failed")
            .is_empty(),
        "the collision created an identity in the other realm"
    );
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(
        listed.len(),
        1,
        "the collision changed the incumbent identity"
    );
    assert_eq!(listed[0].realm_id, identity.realm_id);
    assert_eq!(listed[0].spiffe_id, identity.spiffe_id);

    // The same identity may be written again: ID, realm and SPIFFE ID match.
    let mut updated = identity.clone();
    updated.description = Some("API workload (updated)".to_string());
    repo.create_workload_identity(&updated)
        .await
        .expect("re-create of the same workload identity failed");
    let listed = repo
        .list_workload_identities(&realm)
        .await
        .expect("list workload identities failed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].description, updated.description);
    assert_eq!(
        repo.get_workload_identity_by_spiffe(&realm, &identity.spiffe_id)
            .await
            .expect("get workload identity by SPIFFE ID failed")
            .map(|found| found.id),
        Some(identity.id.clone()),
        "the SPIFFE ID lookup must answer the registered identity"
    );
}

pub async fn assert_workload_identity_delete_scope<R>(repo: &R)
where
    R: RealmRepository + WorkloadRepository,
{
    let realm = RealmId("realm-workload-delete".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-delete".to_string()),
        &realm,
        "https://workload-delete.example.com",
        Some("Workload Delete Realm"),
    )
    .await
    .expect("create workload delete realm failed");
    let other_realm = RealmId("realm-workload-delete-other".to_string());
    repo.create_realm(
        &TenantId("tenant-workload-delete-other".to_string()),
        &other_realm,
        "https://workload-delete-other.example.com",
        Some("Other Workload Delete Realm"),
    )
    .await
    .expect("create other workload delete realm failed");

    let identity = WorkloadIdentity {
        id: "workload-delete-api".to_string(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/delete-api".to_string(),
        description: Some("API workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-api"}),
    };
    repo.create_workload_identity(&identity)
        .await
        .expect("create workload identity failed");
    let certificate = WorkloadCertificate {
        id: "workload-delete-cert".to_string(),
        realm_id: realm.0.clone(),
        workload_id: identity.id.clone(),
        spiffe_id: identity.spiffe_id.clone(),
        serial_number: "01".to_string(),
        x5t_s256: "a".repeat(64),
        public_key_sha256: "b".repeat(64),
        csr_sha256: None,
        certificate_pem: "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----"
            .to_string(),
        issuer_key_ref: "qid-ca://workload/test".to_string(),
        issued_at: 1_800_000_000,
        not_before: 1_800_000_000,
        not_after: 1_800_003_600,
        revoked_at: None,
    };
    repo.store_workload_certificate(&certificate)
        .await
        .expect("store workload certificate failed");

    // Another realm may not delete this identity.
    let err = repo
        .delete_workload_identity(&other_realm, &identity.id)
        .await
        .expect_err("another realm must not delete the identity");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "another realm's delete must be not found, got: {}",
        err.message()
    );
    assert_eq!(
        repo.list_workload_identities(&realm)
            .await
            .expect("list workload identities failed")
            .len(),
        1,
        "another realm's delete removed the identity"
    );

    // An unknown identity is not found in its realm.
    let err = repo
        .delete_workload_identity(&realm, "workload-delete-unknown")
        .await
        .expect_err("an unknown identity must not be deleted");
    assert!(
        matches!(err, qid_core::error::QidError::NotFound { .. }),
        "an unknown identity must be not found, got: {}",
        err.message()
    );

    // The owning realm deletes its own identity.
    repo.delete_workload_identity(&realm, &identity.id)
        .await
        .expect("the owning realm must delete its identity");
    assert!(
        repo.list_workload_identities(&realm)
            .await
            .expect("list workload identities failed")
            .is_empty(),
        "the deleted identity is still listed"
    );
    assert!(
        repo.get_workload_identity_by_spiffe(&realm, &identity.spiffe_id)
            .await
            .expect("get workload identity by spiffe failed")
            .is_none(),
        "the deleted identity is still found by its SPIFFE ID"
    );
    let replacement = WorkloadIdentity {
        id: identity.id.clone(),
        realm_id: realm.0.clone(),
        spiffe_id: "spiffe://corp.example/workload/delete-api-reassigned".to_string(),
        description: Some("Reassigned workload".to_string()),
        trust_domain: "corp.example".to_string(),
        authorities_json: serde_json::json!({"issuer": "ca-reassigned"}),
    };
    repo.create_workload_identity(&replacement)
        .await
        .expect("recreate workload identity under a different SPIFFE subject");
    assert_eq!(
        repo.list_workload_certificates(&realm, Some(&replacement.id))
            .await
            .expect("list retained workload certificate")
            .as_slice(),
        &[certificate],
        "deleting or reusing a workload ID must retain its certificate history"
    );
}

/// A service-account ID and a realm/client pair each name one account.
/// Duplicate creates, including concurrent ones, cannot replace the incumbent;
/// the same client ID in a different realm names an independent account.
pub async fn assert_service_account_identity_ownership<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-ownership".to_string(),
        client_id: "client-alice".to_string(),
        realm_id: "realm-service-account-alice".to_string(),
        description: Some("Alice account".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let duplicate = ServiceAccount {
        client_id: "client-bob".to_string(),
        realm_id: "realm-service-account-bob".to_string(),
        description: Some("Bob account".to_string()),
        ..account.clone()
    };
    let err = repo
        .create_service_account(&duplicate)
        .await
        .expect_err("a second service account for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second service account for one record ID must be a conflict, got: {}",
        err.message()
    );
    let duplicate_identity = ServiceAccount {
        id: "service-account-other-id".into(),
        description: Some("must not replace Alice".into()),
        created_at: 99,
        ..account.clone()
    };
    assert!(matches!(
        repo.create_service_account(&duplicate_identity).await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    let other_realm = ServiceAccount {
        id: "service-account-other-realm".into(),
        realm_id: "realm-service-account-other".into(),
        ..account.clone()
    };
    repo.create_service_account(&other_realm).await.unwrap();
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&other_realm.realm_id, &other_realm.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(&other_realm)).unwrap()
    );

    let contenders = ["service-race-a", "service-race-b"].map(|id| ServiceAccount {
        id: id.into(),
        client_id: "client-race".into(),
        ..account.clone()
    });
    let results = tokio::join!(
        repo.create_service_account(&contenders[0]),
        repo.create_service_account(&contenders[1]),
    );
    let winner = match results {
        (Ok(()), Err(qid_core::error::QidError::Conflict { .. })) => &contenders[0],
        (Err(qid_core::error::QidError::Conflict { .. }), Ok(())) => &contenders[1],
        other => panic!("exactly one concurrent identity create must succeed: {other:?}"),
    };
    assert_eq!(
        serde_json::to_value(
            repo.get_service_account_by_client_id(&winner.realm_id, &winner.client_id)
                .await
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(Some(winner)).unwrap()
    );
    let accounts = repo.list_service_accounts(&account.realm_id).await.unwrap();
    assert_eq!(accounts.len(), 2, "no refused ID may be inserted");
    assert!(accounts.iter().any(|stored| stored.id == account.id));
    assert!(accounts.iter().any(|stored| stored.id == winner.id));

    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("get service account failed")
        .expect("the incumbent service account must still exist");
    assert_eq!(
        stored.id, account.id,
        "the refusal changed the incumbent ID"
    );
    assert_eq!(
        stored.realm_id, account.realm_id,
        "the refusal changed the incumbent owner"
    );
    assert_eq!(
        stored.client_id, account.client_id,
        "the refusal changed the incumbent client"
    );
    assert_eq!(
        stored.description, account.description,
        "the refusal changed the incumbent description"
    );
    assert_eq!(
        stored.created_at, account.created_at,
        "the refusal changed the incumbent creation time"
    );
    assert!(
        repo.get_service_account_by_client_id(&duplicate.realm_id, &duplicate.client_id)
            .await
            .expect("get duplicate service account failed")
            .is_none()
    );
}

/// Scoped service-account deletes refuse missing/foreign rows atomically,
/// while context-free deletes retain their idempotent ID-only behavior.
pub async fn assert_service_account_realm_delete<R>(repo: &R)
where
    R: ServiceAccountRepository,
{
    let account = ServiceAccount {
        id: "service-account-delete".to_string(),
        client_id: "client-service-account-delete".to_string(),
        realm_id: "realm-service-account-delete".to_string(),
        description: Some("Account to delete".to_string()),
        created_at: 1,
    };
    repo.create_service_account(&account)
        .await
        .expect("create service account failed");

    let foreign = repo
        .delete_service_account(Some("another-realm"), &account.id)
        .await
        .expect_err("a foreign realm must not delete the service account");
    assert!(matches!(
        foreign,
        qid_core::error::QidError::NotFound { .. }
    ));
    let missing = repo
        .delete_service_account(Some(&account.realm_id), "missing-service-account")
        .await
        .expect_err("a scoped missing account must be not found");
    assert!(matches!(
        missing,
        qid_core::error::QidError::NotFound { .. }
    ));
    let stored = repo
        .get_service_account_by_client_id(&account.realm_id, &account.client_id)
        .await
        .expect("read the incumbent service account")
        .expect("a foreign delete must leave the account unchanged");
    assert_eq!(stored.realm_id, account.realm_id);
    assert_eq!(stored.client_id, account.client_id);

    repo.delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect("the owning realm should delete its account");
    assert!(
        repo.get_service_account_by_client_id(&account.realm_id, &account.client_id)
            .await
            .expect("read deleted service account")
            .is_none()
    );

    repo.create_service_account(&account)
        .await
        .expect("recreate service account for ID-reuse test");
    repo.delete_service_account(None, &account.id)
        .await
        .expect("unscoped delete should retain ID-only behavior");
    let replacement = ServiceAccount {
        realm_id: "replacement-realm".to_string(),
        client_id: "replacement-client".to_string(),
        ..account.clone()
    };
    repo.create_service_account(&replacement)
        .await
        .expect("create replacement using the released ID");
    let stale = repo
        .delete_service_account(Some(&account.realm_id), &account.id)
        .await
        .expect_err("a stale realm must not delete a replacement account");
    assert!(matches!(stale, qid_core::error::QidError::NotFound { .. }));
    let stored = repo
        .get_service_account_by_client_id(&replacement.realm_id, &replacement.client_id)
        .await
        .expect("read replacement service account")
        .expect("stale scoped deletion must preserve the replacement");
    assert_eq!(stored.id, replacement.id);
    assert_eq!(stored.realm_id, replacement.realm_id);
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("unscoped deletion should remove a replacement");
    repo.delete_service_account(None, &replacement.id)
        .await
        .expect("repeated unscoped missing deletion should be a no-op");
}

/// The owner-bound contract of a device: a record ID names one device, so a
/// second device that carries the same ID is refused and the incumbent is
/// left unchanged.
pub async fn assert_device_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + DeviceRepository,
{
    let realm = RealmId("realm-device-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-device-identity".to_string()),
        &realm,
        "https://device-identity.example.com",
        Some("Device Identity Realm"),
    )
    .await
    .expect("create device identity realm failed");
    let user = qid_core::models::User {
        id: "user-device-identity".to_string(),
        realm_id: realm.0.clone(),
        email: Some("device@example.com".to_string()),
        email_verified: true,
        display_name: Some("Device User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user)
        .await
        .expect("create device user failed");

    let device = Device {
        id: "device-identity-alice".to_string(),
        user_id: user.id.clone(),
        realm_id: realm.0.clone(),
        device_name: Some("Alice device".to_string()),
        device_type: "browser".to_string(),
        posture: vec![],
        registered_at: 1,
        last_seen_at: 1,
    };
    repo.register_device(&device)
        .await
        .expect("register device failed");

    // A second device that carries the record ID is refused.
    let duplicate = Device {
        id: device.id.clone(),
        device_name: Some("duplicate".to_string()),
        ..device.clone()
    };
    let err = repo
        .register_device(&duplicate)
        .await
        .expect_err("a second device for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second device for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_device(&device.id)
        .await
        .expect("get device failed")
        .expect("the incumbent device must still exist");
    assert_eq!(
        stored.device_name, device.device_name,
        "the refusal changed the incumbent"
    );
}

/// Heartbeats bind the timestamp write to the existing device's realm and user.
pub async fn assert_device_heartbeat_ownership<R>(repo: &R)
where
    R: RealmRepository + UserRepository + DeviceRepository,
{
    let realm = RealmId("realm-device-heartbeat".to_string());
    repo.create_realm(
        &TenantId("tenant-device-heartbeat".to_string()),
        &realm,
        "https://device-heartbeat.example.com",
        None,
    )
    .await
    .expect("create heartbeat realm");
    let user = User {
        id: "user-device-heartbeat".to_string(),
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
        .expect("create heartbeat user");
    let mut device = Device {
        id: "device-heartbeat".to_string(),
        realm_id: realm.0,
        user_id: user.id,
        device_name: Some("Heartbeat device".to_string()),
        device_type: "browser".to_string(),
        posture: vec!["managed".to_string()],
        registered_at: 1,
        last_seen_at: 1,
    };
    repo.register_device(&device)
        .await
        .expect("register device");
    device.last_seen_at = 2;
    repo.update_device_last_seen(&device)
        .await
        .expect("same-owner heartbeat succeeds");
    let stored = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        stored.last_seen_at, 2,
        "same-owner heartbeat updates timestamp"
    );
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        serde_json::to_value(&device).unwrap()
    );

    let stale_snapshot = Device {
        last_seen_at: 1,
        ..device.clone()
    };
    repo.update_device_last_seen(&stale_snapshot)
        .await
        .expect("stale same-owner heartbeat succeeds without rollback");
    let stored = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        serde_json::to_value(&device).unwrap(),
        "stale heartbeat must not roll back the newer timestamp"
    );

    let foreign_realm = Device {
        realm_id: "foreign-realm".to_string(),
        last_seen_at: 3,
        ..device.clone()
    };
    let foreign_user = Device {
        user_id: "foreign-user".to_string(),
        last_seen_at: 4,
        ..device.clone()
    };
    for attempt in [foreign_realm, foreign_user] {
        repo.update_device_last_seen(&attempt)
            .await
            .expect("foreign-owner heartbeat is a silent no-op");
        let incumbent = repo.get_device(&device.id).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&incumbent).unwrap(),
            serde_json::to_value(&device).unwrap(),
            "foreign-owner heartbeat must leave the entire incumbent unchanged"
        );
    }
    let missing = Device {
        id: "missing-device-heartbeat".to_string(),
        last_seen_at: 5,
        ..device.clone()
    };
    repo.update_device_last_seen(&missing)
        .await
        .expect("missing heartbeat is a silent no-op");
    assert!(repo.get_device(&missing.id).await.unwrap().is_none());
    let incumbent = repo.get_device(&device.id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&incumbent).unwrap(),
        serde_json::to_value(&device).unwrap()
    );
}

/// The owner-bound contract of a FedCM identity: a record ID names one
/// identity, so a second identity that carries the same ID is refused and
/// the incumbent is left unchanged.
pub async fn assert_fedcm_identity_ownership<R>(repo: &R)
where
    R: RealmRepository + FedCmRepository,
{
    let realm = RealmId("realm-fedcm-identity".to_string());
    repo.create_realm(
        &TenantId("tenant-fedcm-identity".to_string()),
        &realm,
        "https://fedcm-identity.example.com",
        Some("FedCM Identity Realm"),
    )
    .await
    .expect("create fedcm identity realm failed");

    let identity = FedCmIdentity {
        id: "fedcm-identity-alice".to_string(),
        realm_id: realm.0.clone(),
        account_id: "account-alice".to_string(),
        email: "alice@example.com".to_string(),
        name: Some("Alice".to_string()),
        given_name: Some("Alice".to_string()),
        picture_url: None,
        approved_clients: vec![],
    };
    repo.store_fedcm_identity(&identity)
        .await
        .expect("store fedcm identity failed");

    let duplicate = FedCmIdentity {
        id: identity.id.clone(),
        name: Some("duplicate".to_string()),
        ..identity.clone()
    };
    let err = repo
        .store_fedcm_identity(&duplicate)
        .await
        .expect_err("a second fedcm identity for one record ID must fail");
    assert!(
        matches!(err, qid_core::error::QidError::Conflict { .. }),
        "a second fedcm identity for one record ID must be a conflict, got: {}",
        err.message()
    );
    let stored = repo
        .get_fedcm_identities(&realm, "account-alice")
        .await
        .expect("get fedcm identities failed");
    let incumbent = stored
        .iter()
        .find(|i| i.id == identity.id)
        .expect("incumbent must exist");
    assert_eq!(
        incumbent.name, identity.name,
        "the refusal changed the incumbent"
    );
}

/// Realm IDs and issuers are globally unique and refusals preserve ownership.
pub async fn assert_realm_identity_ownership<R>(repo: &R)
where
    R: RealmRepository,
{
    let owner = TenantId("tenant-realm-owner".to_string());
    let realm = RealmId("realm-owner".to_string());
    let issuer = "https://realm-owner.example.com";
    repo.create_realm(&owner, &realm, issuer, Some("Owner realm"))
        .await
        .expect("create incumbent realm failed");

    let other_tenant = TenantId("tenant-realm-other".to_string());
    let duplicate_id = repo
        .create_realm(
            &other_tenant,
            &realm,
            "https://realm-attacker.example.com",
            Some("Other tenant realm"),
        )
        .await
        .expect_err("a realm ID held by another tenant must fail");
    assert!(
        matches!(duplicate_id, qid_core::error::QidError::Conflict { .. }),
        "duplicate realm ID must be a conflict, got: {}",
        duplicate_id.message()
    );
    assert_eq!(
        repo.get_realm_issuer(&realm)
            .await
            .expect("get incumbent issuer failed")
            .as_deref(),
        Some(issuer),
        "duplicate realm ID changed the incumbent issuer"
    );
    assert_eq!(
        repo.get_realm_tenant(&realm)
            .await
            .expect("get incumbent tenant failed")
            .as_deref(),
        Some(owner.as_str()),
        "duplicate realm ID changed the incumbent tenant"
    );

    let duplicate_issuer_realm = RealmId("realm-duplicate-issuer".to_string());
    let duplicate_issuer = repo
        .create_realm(
            &other_tenant,
            &duplicate_issuer_realm,
            issuer,
            Some("Duplicate issuer realm"),
        )
        .await
        .expect_err("a realm issuer already held by another ID must fail");
    assert!(
        matches!(duplicate_issuer, qid_core::error::QidError::Conflict { .. }),
        "duplicate realm issuer must be a conflict, got: {}",
        duplicate_issuer.message()
    );
    assert!(
        repo.get_realm_issuer(&duplicate_issuer_realm)
            .await
            .expect("get rejected realm issuer failed")
            .is_none(),
        "duplicate issuer created another realm"
    );
    assert!(
        repo.get_realm_tenant(&duplicate_issuer_realm)
            .await
            .expect("get rejected realm tenant failed")
            .is_none(),
        "duplicate issuer created another tenant binding"
    );

    let unrelated = RealmId("realm-unrelated".to_string());
    repo.create_realm(
        &other_tenant,
        &unrelated,
        "https://realm-unrelated.example.com",
        Some("Unrelated realm"),
    )
    .await
    .expect("a distinct realm identity must be allowed");
    assert_eq!(
        repo.get_realm_tenant(&unrelated)
            .await
            .expect("get unrelated realm tenant failed")
            .as_deref(),
        Some(other_tenant.as_str())
    );
}
