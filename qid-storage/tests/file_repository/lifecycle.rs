use super::*;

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
