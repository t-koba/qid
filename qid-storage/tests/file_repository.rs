#![cfg(test)]

use qid_core::models::{
    AuditEvent, AuthorizationCode, CiamVerificationChallengeRecord, Client, Session, TokenFamily,
    User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{
    AnyRepository, FileFlushMode, FileRepository, SiemDeliveryRecord, SiemDeliveryStatus,
    prelude::*,
};
use std::sync::Arc;
use std::time::Duration;

async fn setup() -> Arc<FileRepository> {
    let path = std::env::temp_dir().join(format!("qid_file_test_{}.json", ulid::Ulid::new()));
    setup_at(path).await
}

async fn setup_at(path: std::path::PathBuf) -> Arc<FileRepository> {
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    qid_storage::RealmRepository::create_realm(
        repo.as_ref(),
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo
}

#[tokio::test]
async fn file_session_crud() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let session = Session {
        id: "session-1".to_string(),
        realm_id: "test".to_string(),
        user_id: "user-1".to_string(),
        auth_time: now,
        acr: None,
        amr: Vec::new(),
        absolute_expires_at: now + 3600,
        idle_expires_at: now + 900,
        revoked: false,
        created_at: now,
        cnf: None,
    };
    repo.create_session(&session).await.unwrap();
    let loaded = repo.get_session("session-1").await.unwrap().unwrap();
    assert_eq!(loaded.user_id, "user-1");
    assert!(!loaded.revoked);
    repo.revoke_session("session-1", None).await.unwrap();
    let after_revoke = repo.get_session("session-1").await.unwrap().unwrap();
    assert!(after_revoke.revoked);
}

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
async fn file_authorization_code_single_use() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let code = AuthorizationCode {
        client_registration_id: Some("client-1".to_string()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "code-hash-1".to_string(),
        client_id: "client-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "test".to_string(),
        redirect_uri: "https://example.com/cb".to_string(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: vec!["openid".to_string()],
        resource: Vec::new(),
        authorization_details: None,
        expires_at: now + 3600,
        used: false,
        created_at: now,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_authorization_code(&code).await.unwrap();
    let loaded = repo
        .get_authorization_code("code-hash-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.client_id, "client-1");
    repo.mark_authorization_code_used(&code).await.unwrap();
    let second_use = repo.mark_authorization_code_used(&code).await;
    assert!(second_use.is_err(), "second use must be rejected");
}

fn test_family(id: &str, hash: &str, issued_at: u64, deadline: Option<u64>) -> TokenFamily {
    TokenFamily {
        client_registration_id: Some("client-1".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: "user-1".to_string(),
        client_id: "client-1".to_string(),
        realm_id: "test".to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

#[tokio::test]
async fn file_token_family_reuse_detected() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-1", "hash-v1", now, Some(now + 86_400));
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    let fetched = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert_eq!(fetched.refresh_expires_at, family.refresh_expires_at);
    // Same hash presented twice must be detected
    let result = repo
        .update_token_family_refresh_hash("tf-1", "test", "hash-v1", "hash-v1", 7200)
        .await;
    assert!(
        result.is_err(),
        "same hash reuse must be rejected as replay"
    );
}

#[tokio::test]
async fn file_audit_chain_hash_integrity() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();

    let event1 = AuditEvent {
        id: "evt-1".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin".to_string(),
        action: "user.create".to_string(),
        target_type: "User".to_string(),
        target_id: "user-1".to_string(),
        reason: "test".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    }
    .with_chain_hashes(None);
    let event1_hash = event1.event_hash.clone();
    repo.append_audit_event(&event1).await.unwrap();

    let event2 = AuditEvent {
        id: "evt-2".to_string(),
        realm_id: Some("test".to_string()),
        actor: "admin".to_string(),
        action: "user.delete".to_string(),
        target_type: "User".to_string(),
        target_id: "user-1".to_string(),
        reason: "cleanup".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: now + 1,
        previous_hash: event1_hash,
        event_hash: None,
    }
    .with_chain_hashes(event1.event_hash);
    repo.append_audit_event(&event2).await.unwrap();

    // Verify chain integrity via the repository's verification method
    let realm_verification = repo.verify_audit_chain(Some(&"test".into())).await.unwrap();
    assert!(realm_verification.valid, "audit chain must be valid");
    assert_eq!(
        realm_verification.checked_events, 2,
        "must verify both events"
    );
    assert_eq!(
        realm_verification.last_event_id,
        Some("evt-2".to_string()),
        "last event id must be the most recent"
    );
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
async fn any_repository_close_joins_interval_flusher_and_releases_store_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let path = path.to_str().unwrap().to_string();
    let flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let repo = AnyRepository::connect_with_file_flush_mode(&path, flush_mode)
        .await
        .unwrap();
    qid_storage::RealmRepository::create_realm(
        &repo,
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-close".to_string(),
        realm_id: "test".to_string(),
        email: Some("close@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    repo.close().await.unwrap();

    let reopened = AnyRepository::connect_with_file_flush_mode(&path, flush_mode)
        .await
        .expect("close should stop the flusher and release the file lock");
    assert!(
        reopened
            .get_user_by_email(&RealmId::from("test"), "close@example.com")
            .await
            .unwrap()
            .is_some(),
        "close should persist interval-mode writes before reopening"
    );
    reopened.close().await.unwrap();
}

#[tokio::test]
async fn file_interval_flush_defers_disk_write_until_flush() {
    let path = std::env::temp_dir().join(format!("qid_file_flush_{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new_with_flush_mode(
        path.to_str().unwrap(),
        FileFlushMode::Interval(Duration::from_secs(60)),
    )
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    qid_storage::RealmRepository::create_realm(
        &repo,
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    let before_flush = tokio::fs::read_to_string(&path).await.unwrap();

    repo.create_user(&User {
        id: "user-interval".to_string(),
        realm_id: "test".to_string(),
        email: Some("interval@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    let dirty_content = tokio::fs::read_to_string(&path).await.unwrap();
    assert_eq!(dirty_content, before_flush);

    repo.flush().await.unwrap();
    let flushed_content = tokio::fs::read_to_string(&path).await.unwrap();
    assert!(
        flushed_content.contains("user-interval"),
        "manual flush must persist dirty store"
    );
}

#[tokio::test]
async fn file_repository_rejects_second_process_lock_holder() {
    let path = std::env::temp_dir().join(format!("qid_file_lock_{}.json", ulid::Ulid::new()));
    let first = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    let second = FileRepository::new(path.to_str().unwrap()).await;

    let error = second.expect_err("second repository must not acquire the same file lock");
    assert!(
        format!("{error:?}").contains("file storage is already locked"),
        "error must clearly explain the process lock failure: {error:?}"
    );

    drop(first);
    let reopened = FileRepository::new(path.to_str().unwrap()).await;
    assert!(
        reopened.is_ok(),
        "lock must be released when the first repository is dropped"
    );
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
async fn file_refresh_rotation_single_winner() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-race", "hash-v0", now, None);
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    // Both requests read "hash-v0" before either update (barrier after read).
    let r1 = repo.update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v1", 7000);
    let r2 = repo.update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v2", 7000);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "exactly one overlapping rotation must win, got {r1:?} / {r2:?}"
    );
    let current = repo
        .get_token_family("tf-race")
        .await
        .unwrap()
        .unwrap()
        .current_refresh_hash;
    assert!(
        current == "hash-v1" || current == "hash-v2",
        "winner hash must be stored, got {current}"
    );
    let stored = repo.get_token_family("tf-race").await.unwrap().unwrap();
    assert_eq!(
        stored.refresh_expires_at,
        Some(7000),
        "rotation must pin the deadline"
    );
    // Stale expected hash must not rotate again.
    let stale = repo
        .update_token_family_refresh_hash("tf-race", "test", "hash-v0", "hash-v3", 7000)
        .await;
    assert!(stale.is_err(), "stale expected hash must be rejected");
}

#[tokio::test]
async fn file_refresh_rotation_revoked_stays_revoked() {
    let repo = setup().await;
    let now = qid_core::util::now_seconds();
    let family = test_family("tf-revoked", "hash-v0", now, None);
    repo.create_client(&sample_client("client-1", "test", "client-1"))
        .await
        .unwrap();
    repo.create_token_family(&family).await.unwrap();
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    let result = repo
        .update_token_family_refresh_hash("tf-revoked", "test", "hash-v0", "hash-v1", 7000)
        .await;
    assert!(
        result.is_err(),
        "no successful consumption after revocation"
    );
}

#[tokio::test]
async fn file_interval_flush_retries_after_transient_failure() {
    let path = std::env::temp_dir().join(format!("qid_file_retry_{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new_with_flush_mode(
        path.to_str().unwrap(),
        FileFlushMode::Interval(Duration::from_secs(60)),
    )
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    qid_storage::RealmRepository::create_realm(
        &repo,
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();

    repo.create_user(&User {
        id: "user-retry".to_string(),
        realm_id: "test".to_string(),
        email: Some("retry@example.com".to_string()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    let tmp_path = path.with_added_extension("stage");
    // Ensure a clean slate, then block the atomic write with a foreign file
    // at the stage directory path (never deleted by save or open).
    let _ = tokio::fs::remove_file(&tmp_path).await;
    let _ = tokio::fs::remove_dir_all(&tmp_path).await;
    tokio::fs::write(&tmp_path, b"block").await.unwrap();

    let first = repo.flush().await;
    assert!(
        first.is_err(),
        "transient storage failure must be reported, got {first:?}"
    );

    tokio::fs::remove_file(&tmp_path).await.unwrap();

    // No further mutation: retry must persist the outstanding write.
    repo.flush().await.unwrap();
    let flushed = tokio::fs::read_to_string(&path).await.unwrap();
    assert!(
        flushed.contains("user-retry"),
        "retry flush must persist outstanding write without another mutation"
    );
}

use qid_core::test_helpers::sample_cross_realm_client as sample_client;

/// A client id is answered in one read over the named realms.
#[tokio::test]
async fn file_client_lookup_across_realms_reads_only_the_named_realms() {
    let repo = setup().await;
    qid_storage::RealmRepository::create_realm(
        repo.as_ref(),
        &TenantId::from("tenant-1"),
        &RealmId::from("other"),
        "https://id.example.com/other",
        Some("Other Realm"),
    )
    .await
    .unwrap();
    repo.create_client(&sample_client("client-a", "test", "shared-app"))
        .await
        .unwrap();
    repo.create_client(&sample_client("client-b", "other", "shared-app"))
        .await
        .unwrap();
    repo.create_client(&sample_client("client-c", "test", "other-app"))
        .await
        .unwrap();

    let both = repo
        .find_clients_by_client_id(
            &[RealmId::from("test"), RealmId::from("other")],
            "shared-app",
        )
        .await
        .unwrap();
    assert_eq!(both.len(), 2);

    let one = repo
        .find_clients_by_client_id(&[RealmId::from("test")], "shared-app")
        .await
        .unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].realm_id, "test");

    let unnamed = repo
        .find_clients_by_client_id(&[RealmId::from("other")], "other-app")
        .await
        .unwrap();
    assert!(unnamed.is_empty());

    let none = repo
        .find_clients_by_client_id(&[], "shared-app")
        .await
        .unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn file_client_require_par_round_trip() {
    let repo = setup().await;
    let mut flagged = sample_client("client-par", "test", "par-required-app");
    flagged.require_pushed_authorization_requests = true;
    repo.create_client(&flagged).await.unwrap();
    let loaded = repo
        .get_client_by_client_id(&RealmId::from("test"), "par-required-app")
        .await
        .unwrap()
        .expect("flagged client must be found");
    assert!(
        loaded.require_pushed_authorization_requests,
        "the RFC 9126 PAR flag must survive file persistence"
    );

    let mut cleared = loaded.clone();
    cleared.require_pushed_authorization_requests = false;
    repo.update_client(&cleared).await.unwrap();
    let reloaded = repo
        .get_client_by_client_id(&RealmId::from("test"), "par-required-app")
        .await
        .unwrap()
        .expect("updated client must be found");
    assert!(
        !reloaded.require_pushed_authorization_requests,
        "clearing the PAR flag must survive file persistence"
    );

    // A record written before the flag existed carries no key, so the
    // serde default keeps it opt-in rather than locking the client out.
    let legacy: Client = serde_json::from_value(serde_json::json!({
        "id": "client-legacy",
        "realm_id": "test",
        "client_id": "legacy-app",
        "client_type": "public",
        "redirect_uris": [],
        "grant_types": ["authorization_code"],
    }))
    .expect("a client record without the PAR flag must still parse");
    assert!(
        !legacy.require_pushed_authorization_requests,
        "the PAR flag defaults to false for legacy records"
    );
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
