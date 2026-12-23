use super::*;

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
