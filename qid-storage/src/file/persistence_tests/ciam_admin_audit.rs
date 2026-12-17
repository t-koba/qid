use super::super::*;
use super::support::*;

#[tokio::test]
async fn file_ciam_progressive_profile_legacy_keys_migrate_offline() {
    let (file, empty_repo) = TestFile::new().await;
    drop(empty_repo);
    let mut store = Store::default();
    for (key, realm, user) in [
        ("team_blue:person", "team_blue", "person"),
        ("team:blue_person", "team", "blue_person"),
    ] {
        store.ciam_profiles.insert(
            key.to_string(),
            CiamProgressiveProfile {
                id: "legacy-collision-id".to_string(),
                realm_id: realm.to_string(),
                user_id: user.to_string(),
                profile_json: serde_json::json!({"owner": user}),
                passwordless_migrated_at: None,
                created_at: 100,
                updated_at: 100,
            },
        );
    }
    let legacy = file.0.with_added_extension("legacy.json");
    tokio::fs::write(&legacy, serde_json::to_vec(&store).unwrap())
        .await
        .unwrap();
    migrate_legacy_file_store(&legacy, &file.0).unwrap();

    let repo = FileRepository::new(file.0.to_str().unwrap()).await.unwrap();
    let mut first = repo
        .get_ciam_progressive_profile(&"team_blue".into(), "person")
        .await
        .unwrap()
        .unwrap();
    let second = repo
        .get_ciam_progressive_profile(&"team".into(), "blue_person")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.id, "legacy-collision-id");
    assert_eq!(second.id, "legacy-collision-id");
    first.profile_json = serde_json::json!({"owner": "updated"});
    first.updated_at = 200;
    repo.store_ciam_progressive_profile(&first).await.unwrap();
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap(),
        Some(second.clone())
    );

    let persisted = decode_current_store_bytes(&tokio::fs::read(&file.0).await.unwrap());
    assert!(persisted.ciam_profiles.contains_key("9:team_blueperson"));
    assert!(persisted.ciam_profiles.contains_key("4:teamblue_person"));
    repo.delete_ciam_progressive_profile(&"team_blue".into(), "person")
        .await
        .unwrap();
    assert!(
        repo.get_ciam_progressive_profile(&"team_blue".into(), "person")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        repo.get_ciam_progressive_profile(&"team".into(), "blue_person")
            .await
            .unwrap(),
        Some(second)
    );
}

fn retention_config(realm_id: Option<&str>, days: u64) -> AuditRetentionConfig {
    AuditRetentionConfig {
        realm_id: realm_id.map(str::to_owned),
        retention_days: days,
        legal_hold: days == 90,
        updated_by: "legacy-admin".into(),
        reason: "preserve legacy values".into(),
        updated_at: 123,
    }
}

#[tokio::test]
async fn file_audit_retention_legacy_keys_migrate_offline() {
    // Legacy stores can contain either the global or sentinel-named realm row,
    // not both. Its realm_id, rather than its ambiguous key, determines identity.
    for sentinel_realm in [None, Some("__global__")] {
        let (file, empty_repo) = TestFile::new().await;
        drop(empty_repo);
        let mut store = Store::default();
        let configs = [
            ("__global__", retention_config(sentinel_realm, 90)),
            ("global", retention_config(Some("global"), 30)),
            ("realm-a", retention_config(Some("realm-a"), 60)),
        ];
        store.audit_retention_configs = configs
            .iter()
            .map(|(key, config)| (key.to_string(), config.clone()))
            .collect();
        let legacy = file.0.with_added_extension("legacy.json");
        tokio::fs::write(&legacy, serde_json::to_vec(&store).unwrap())
            .await
            .unwrap();
        migrate_legacy_file_store(&legacy, &file.0).unwrap();

        let repo = file.reopen().await;
        for (_, expected) in &configs {
            let realm = expected.realm_id.as_deref().map(RealmId::from);
            assert_eq!(
                repo.get_audit_retention_config(realm.as_ref())
                    .await
                    .unwrap(),
                Some(expected.clone())
            );
        }
        let persisted = tokio::fs::read(&file.0).await.unwrap();
        let migrated = decode_current_store_bytes(&persisted);
        assert_eq!(migrated.audit_retention_configs.len(), configs.len());
        for (_, config) in &configs {
            let key = crate::domain::audit_retention_stream_id(config.realm_id.as_deref());
            assert_eq!(migrated.audit_retention_configs.get(&key), Some(config));
        }
        drop(repo);
        let reopened = file.reopen().await;
        assert_eq!(
            tokio::fs::read(&file.0).await.unwrap(),
            persisted,
            "reopening migrated keys must be a no-op"
        );
        drop(reopened);
    }
}

#[tokio::test]
async fn file_audit_retention_duplicate_streams_fail_without_rewriting() {
    let (file, empty_repo) = TestFile::new().await;
    drop(empty_repo);
    let mut store = Store::default();
    store
        .audit_retention_configs
        .insert("__global__".into(), retention_config(None, 90));
    store
        .audit_retention_configs
        .insert("global".into(), retention_config(None, 30));
    let original = serde_json::to_vec(&store).unwrap();
    let legacy = file.0.with_added_extension("legacy.json");
    tokio::fs::write(&legacy, &original).await.unwrap();
    let error = migrate_legacy_file_store(&legacy, &file.0).unwrap_err();
    assert!(
        error
            .message()
            .contains("duplicate audit retention streams")
    );
    assert_eq!(tokio::fs::read(&legacy).await.unwrap(), original);
    assert!(!file.0.exists());
    assert_eq!(store.audit_retention_configs.len(), 2);
    assert!(
        rekey_records(
            &mut store.audit_retention_configs,
            |c| crate::domain::audit_retention_stream_id(c.realm_id.as_deref()),
            "audit retention streams",
        )
        .is_err()
    );
    assert_eq!(
        serde_json::to_vec(&store).unwrap(),
        original,
        "failed rekey must also leave in-memory records intact"
    );
}

fn verification_challenge() -> CiamVerificationChallengeRecord {
    CiamVerificationChallengeRecord {
        id: "attempt-test".into(),
        realm_id: "test".into(),
        user_id: "user".into(),
        channel: "email".into(),
        address: "user@example.com".into(),
        purpose: "email_verification".into(),
        code_hash: "code-hash".into(),
        attempt_count: 0,
        expires_at_epoch_seconds: 200,
        consumed_at_epoch_seconds: None,
        created_at_epoch_seconds: 100,
    }
}

#[tokio::test]
async fn failed_immediate_ciam_attempt_restores_live_and_persisted_challenge() {
    let (file, repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    let (reached, resume) = pause_next_write(&repo, true);
    let realm_id = "test".into();
    let mut attempt = Box::pin(repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        true,
        150,
        3,
    ));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    resume.send(()).unwrap();
    assert!(complete(attempt).await.is_err());

    let current = repo
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 0);
    assert_eq!(current.consumed_at_epoch_seconds, None);
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
    drop(repo);
    let reopened = file.reopen().await;
    let current = reopened
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 0);
    assert_eq!(current.consumed_at_epoch_seconds, None);
}

#[tokio::test]
async fn cancelled_immediate_ciam_attempt_finishes_persistence() {
    let (file, repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let (reached, resume) = pause_next_write(&repo, false);
    let realm_id = "test".into();
    let mut attempt = Box::pin(repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        true,
        150,
        3,
    ));
    assert_pending(attempt.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    drop(attempt);
    resume.send(()).unwrap();
    drop(complete(repo.save_lock.lock()).await);

    let current = repo
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 1);
    assert_eq!(current.consumed_at_epoch_seconds, Some(150));
    let persisted = decode_current_store_bytes(&tokio::fs::read(&file.0).await.unwrap());
    let stored = &persisted.ciam_verification_challenges[&challenge.id];
    assert_eq!(stored.attempt_count, 1);
    assert_eq!(stored.consumed_at_epoch_seconds, Some(150));
    drop(repo);
    let reopened = file.reopen().await;
    let current = reopened
        .get_ciam_verification_challenge(&realm_id, &challenge.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.attempt_count, 1);
    assert_eq!(current.consumed_at_epoch_seconds, Some(150));
}

#[tokio::test]
async fn interval_ciam_attempt_remains_dirty_until_flush() {
    let (file, mut repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let persisted = tokio::fs::read(&file.0).await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let realm_id = "test".into();
    repo.attempt_ciam_verification_challenge(
        &realm_id,
        &challenge.id,
        &challenge.code_hash,
        false,
        150,
        3,
    )
    .await
    .unwrap();

    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(tokio::fs::read(&file.0).await.unwrap(), persisted);
    assert_eq!(
        repo.get_ciam_verification_challenge(&realm_id, &challenge.id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        1
    );
    repo.flush().await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let reopened = file.reopen().await;
    assert_eq!(
        reopened
            .get_ciam_verification_challenge(&realm_id, &challenge.id)
            .await
            .unwrap()
            .unwrap()
            .attempt_count,
        1
    );
}

#[tokio::test]
async fn admin_elevation_cleanup_failure_rolls_back_rows_and_index() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store_admin_elevation(&AdminElevation {
        id: "expired".into(),
        tenant_id: "tenant".into(),
        admin_id: "admin".into(),
        source_session_id: Some("session".into()),
        acr: None,
        amr: vec![],
        elevation_expires_at: 10,
        created_at: 1,
    })
    .await
    .unwrap();
    let disk = std::fs::read(&path).unwrap();
    let stage = path.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::write(&stage, b"block").unwrap();
    assert!(repo.cleanup_expired_admin_elevations(10, 1).await.is_err());
    assert!(repo.get_admin_elevation("expired").await.unwrap().is_some());
    assert_eq!(std::fs::read(&path).unwrap(), disk);
    std::fs::remove_file(path.with_added_extension("stage")).unwrap();
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 1).await.unwrap(),
        1
    );
    assert!(repo.get_admin_elevation("expired").await.unwrap().is_none());
}

#[tokio::test]
async fn admin_elevation_cleanup_visits_only_the_expired_batch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let elevation = |id: String, expiry| AdminElevation {
        id,
        tenant_id: "tenant".into(),
        admin_id: "admin".into(),
        source_session_id: None,
        acr: None,
        amr: vec![],
        elevation_expires_at: expiry,
        created_at: 1,
    };
    // Write a fixture once rather than persisting thousands of individual inserts.
    // Opening it must derive the index solely from the serialized rows.
    let mut store = Store::default();
    for i in 0..4096 {
        let row = elevation(format!("live-{i:04}"), i64::MAX as u64);
        store.admin_elevations.insert(row.id.clone(), row);
    }
    for (id, expiry) in [("z", 10), ("first", 9), ("a", 10)] {
        let row = elevation(id.into(), expiry);
        store.admin_elevations.insert(row.id.clone(), row);
    }
    std::fs::write(&path, encode_store_document(&store).unwrap()).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.store_admin_elevation(&elevation("m".into(), 10))
        .await
        .unwrap();

    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 2).await.unwrap(),
        2
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        2
    );
    for id in ["first", "a"] {
        assert!(repo.get_admin_elevation(id).await.unwrap().is_none());
    }
    for id in ["m", "z"] {
        assert!(repo.get_admin_elevation(id).await.unwrap().is_some());
    }
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 10).await.unwrap(),
        2
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        4
    );
    assert_eq!(
        repo.cleanup_expired_admin_elevations(10, 10).await.unwrap(),
        0
    );
    assert_eq!(
        repo.admin_elevation_cleanup_visits.load(Ordering::Relaxed),
        4
    );
    {
        let store = repo.store.read().await;
        assert_eq!(store.admin_elevations.len(), 4096);
        assert_eq!(store.admin_elevation_expiries.len(), 4096);
    }
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(persisted["store"].get("admin_elevation_expiries").is_none());
    drop(repo);

    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        reopened
            .cleanup_expired_admin_elevations(i64::MAX as u64, 2)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        reopened
            .admin_elevation_cleanup_visits
            .load(Ordering::Relaxed),
        2
    );
    assert!(
        reopened
            .get_admin_elevation("live-0000")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .get_admin_elevation("live-0001")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        reopened
            .get_admin_elevation("live-0002")
            .await
            .unwrap()
            .is_some()
    );
}
