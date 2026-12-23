use super::*;

#[tokio::test]
async fn file_ciam_verification_attempts_survive_reopen_and_legacy_rows_default_zero() {
    let path =
        std::env::temp_dir().join(format!("qid_file_ciam_attempts_{}.json", ulid::Ulid::new()));
    let repo = setup_at(path.clone()).await;
    let challenge = CiamVerificationChallengeRecord {
        id: "verify-persist".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-1".to_string(),
        channel: "email".to_string(),
        address: "persist@example.com".to_string(),
        purpose: "email_verification".to_string(),
        code_hash: "persisted-code-hash".to_string(),
        attempt_count: 0,
        expires_at_epoch_seconds: 1_800_000_600,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 1_800_000_000,
    };
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    repo.attempt_ciam_verification_challenge(
        &RealmId::from("test"),
        &challenge.id,
        &challenge.code_hash,
        false,
        1_800_000_010,
        5,
    )
    .await
    .unwrap();
    drop(repo);

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let loaded = repo
        .get_ciam_verification_challenge(&RealmId::from("test"), &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.attempt_count, 1);
    drop(repo);

    let stored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut legacy = stored["store"].clone();
    legacy["ciam_verification_challenges"][&challenge.id]
        .as_object_mut()
        .unwrap()
        .remove("attempt_count");
    let legacy_path = path.with_added_extension("legacy.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    qid_storage::migrate_legacy_file_store(&legacy_path, &path).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let legacy = repo
        .get_ciam_verification_challenge(&RealmId::from("test"), &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(legacy.attempt_count, 0);
}

#[tokio::test]
async fn file_concurrent_user_writes_survive_reload() {
    let path = std::env::temp_dir().join(format!("qid_file_concurrent_{}.json", ulid::Ulid::new()));
    {
        let repo = setup_at(path.clone()).await;
        let mut tasks = Vec::new();
        for i in 0..100 {
            let repo = Arc::clone(&repo);
            tasks.push(tokio::spawn(async move {
                let user = User {
                    id: format!("user-{i:03}"),
                    realm_id: "test".to_string(),
                    email: Some(format!("user-{i:03}@example.com")),
                    email_verified: true,
                    display_name: Some(format!("User {i:03}")),
                    failed_login_attempts: 0,
                    locked_until: None,
                    org: None,
                };
                repo.create_user(&user).await
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
    }

    let reloaded = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let users = reloaded.list_users(&RealmId::from("test")).await.unwrap();
    assert_eq!(users.len(), 100, "all concurrent writes must be durable");
}

#[tokio::test]
async fn file_user_pages_are_stable() {
    let repo = setup().await;
    for id in ["user-c", "user-a", "user-b"] {
        repo.create_user(&User {
            id: id.to_string(),
            realm_id: "test".to_string(),
            email: Some(format!("{id}@example.com")),
            email_verified: true,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    }

    let page = repo
        .list_users_page(&RealmId::from("test"), 1, 1)
        .await
        .unwrap();

    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, "user-b");
}

#[tokio::test]
async fn file_siem_delivery_queue_survives_reload() {
    let path = std::env::temp_dir().join(format!("qid_file_siem_{}.json", ulid::Ulid::new()));
    {
        let repo = setup_at(path.clone()).await;
        repo.upsert_siem_delivery(&SiemDeliveryRecord {
            id: "delivery-1".to_string(),
            realm_id: Some("test".to_string()),
            endpoint_url: "https://siem.example.com/audit".to_string(),
            payload_json: serde_json::json!({"event_count": 1}),
            attempts: 2,
            next_retry_at: Some(300),
            status: SiemDeliveryStatus::Pending,
            last_error: Some("temporary failure".to_string()),
            created_at: 100,
            updated_at: 200,
        })
        .await
        .unwrap();
    }

    let reloaded = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let deliveries = reloaded
        .list_siem_deliveries(Some("test"), Some(SiemDeliveryStatus::Pending), 10)
        .await
        .unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].id, "delivery-1");
    assert_eq!(deliveries[0].attempts, 2);
}

#[tokio::test]
async fn file_polling_grant_targets_survive_reopen_and_legacy_records_default_empty() {
    use qid_core::models::{BackchannelAuthenticationGrant, DeviceAuthorizationGrant};
    let path = std::env::temp_dir().join(format!("qid_grant_targets_{}.json", ulid::Ulid::new()));
    let repo = setup_at(path.clone()).await;
    let mut device: DeviceAuthorizationGrant = serde_json::from_value(serde_json::json!({
        "client_registration_id": "record", "device_code_hash": "device", "user_code": "user-code", "client_id": "client", "realm_id": "test",
        "scopes": ["read"], "user_id": null, "expires_at": 3000, "approved_at": null, "consumed": false, "created_at": 1
    })).unwrap();
    let mut ciba: BackchannelAuthenticationGrant = serde_json::from_value(serde_json::json!({
        "client_registration_id": "record", "auth_req_id_hash": "ciba", "client_id": "client", "realm_id": "test", "login_hint": "user@example.com",
        "binding_message": null, "scopes": ["read"], "user_id": null, "expires_at": 3000,
        "approved_at": null, "consumed": false, "created_at": 1
    })).unwrap();
    assert!(device.resource.is_empty() && device.audience.is_empty());
    assert!(ciba.resource.is_empty() && ciba.audience.is_empty());
    let client = sample_client("record", "test", "client");
    repo.create_client(&client).await.unwrap();
    device.resource = vec!["https://api.example.com/bound".into()];
    device.audience = vec!["api://bound".into()];
    ciba.resource = device.resource.clone();
    ciba.audience = device.audience.clone();
    repo.store_device_authorization_grant(&device)
        .await
        .unwrap();
    repo.store_backchannel_authentication_grant(&ciba)
        .await
        .unwrap();
    drop(repo);
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let loaded = repo
        .get_device_authorization_grant("device")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.resource, device.resource);
    assert_eq!(loaded.audience, device.audience);
    let loaded = repo
        .get_backchannel_authentication_grant("ciba")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.resource, ciba.resource);
    assert_eq!(loaded.audience, ciba.audience);
    drop(repo);
    let stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut legacy = stored["store"].clone();
    for (table, key) in [
        ("device_authorization_grants", "device"),
        ("backchannel_authentication_grants", "ciba"),
    ] {
        let row = legacy[table][key].as_object_mut().unwrap();
        row.remove("resource");
        row.remove("audience");
    }
    let legacy_path = path.with_added_extension("legacy.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    std::fs::remove_file(&path).unwrap();
    qid_storage::migrate_legacy_file_store(&legacy_path, &path).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let legacy = repo
        .get_device_authorization_grant("device")
        .await
        .unwrap()
        .unwrap();
    assert!(legacy.resource.is_empty() && legacy.audience.is_empty());
    let legacy = repo
        .get_backchannel_authentication_grant("ciba")
        .await
        .unwrap()
        .unwrap();
    assert!(legacy.resource.is_empty() && legacy.audience.is_empty());
    drop(repo);
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    stored["store"]["device_authorization_grants"]["device"]
        .as_object_mut()
        .unwrap()
        .remove("client_registration_id");
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    assert!(FileRepository::new(path.to_str().unwrap()).await.is_err());
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn file_device_user_code_ambiguity_fails_closed_without_changing_legacy_records() {
    let path = std::env::temp_dir().join(format!(
        "qid_duplicate_user_code_{}.json",
        ulid::Ulid::new()
    ));
    let repo = setup_at(path.clone()).await;
    drop(repo);

    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let grants = stored["store"]["device_authorization_grants"]
        .as_object_mut()
        .expect("serialized file store has its grant map");
    for device_code_hash in ["device-one", "device-two"] {
        grants.insert(
            device_code_hash.into(),
            serde_json::json!({
                "device_code_hash": device_code_hash,
                "user_code": "DUPLICATE-CODE", "client_registration_id": "record",
                "client_id": "client",
                "realm_id": "test",
                "scopes": ["read"],
                "user_id": null,
                "expires_at": 3000,
                "approved_at": null,
                "consumed": false,
                "last_poll_at": null,
                "poll_interval_seconds": 5,
                "created_at": 1,
                "resource": [],
                "audience": []
            }),
        );
    }
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    let legacy_bytes = std::fs::read(&path).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();

    assert!(matches!(
        repo.get_device_authorization_grant_by_user_code("DUPLICATE-CODE")
            .await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    assert!(matches!(
        repo.approve_device_authorization_grant("DUPLICATE-CODE", "user", 10)
            .await,
        Err(qid_core::error::QidError::Conflict { .. })
    ));
    assert!(
        repo.get_device_authorization_grant_by_user_code("MISSING-CODE")
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        repo.approve_device_authorization_grant("MISSING-CODE", "user", 10)
            .await,
        Err(qid_core::error::QidError::NotFound { .. })
    ));
    for device_code_hash in ["device-one", "device-two"] {
        let grant = repo
            .get_device_authorization_grant(device_code_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(grant.user_code, "DUPLICATE-CODE");
        assert!(grant.user_id.is_none());
        assert!(grant.approved_at.is_none());
    }
    assert_eq!(std::fs::read(&path).unwrap(), legacy_bytes);

    repo.create_client(&sample_client("record", "test", "client"))
        .await
        .unwrap();
    let unique: qid_core::models::DeviceAuthorizationGrant =
        serde_json::from_value(serde_json::json!({
                   "device_code_hash": "device-unique",
        "client_registration_id": "record",
                   "user_code": "UNIQUE-CODE",
                   "client_id": "client",
                   "realm_id": "test",
                   "scopes": ["read"],
                   "user_id": null,
                   "expires_at": 3000,
                   "approved_at": null,
                   "consumed": false,
                   "last_poll_at": null,
                   "poll_interval_seconds": 5,
                   "created_at": 1,
                   "resource": [],
                   "audience": []
               }))
        .unwrap();
    repo.store_device_authorization_grant(&unique)
        .await
        .unwrap();
    let found = repo
        .get_device_authorization_grant_by_user_code("UNIQUE-CODE")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.device_code_hash, "device-unique");
    repo.approve_device_authorization_grant("UNIQUE-CODE", "user", 20)
        .await
        .unwrap();
    let approved = repo
        .get_device_authorization_grant("device-unique")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.user_id.as_deref(), Some("user"));
    assert_eq!(approved.approved_at, Some(20));

    drop(repo);
    std::fs::remove_file(path).unwrap();
}
