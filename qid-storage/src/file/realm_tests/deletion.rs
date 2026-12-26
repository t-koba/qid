use super::*;

#[tokio::test]
async fn realm_deletion_immediate_is_atomic_and_survives_reopen_and_recreation() {
    let (file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.flush_store().await.unwrap();
    let before = snapshot(&repo).await;

    // Deterministically pause/fail persistence. While paused neither readers
    // nor another save can observe/persist the tentative deletion.
    let (reached, resume) = fail_next_flush(&repo);
    let realm: RealmId = "realm".into();
    let tenant: TenantId = "tenant".into();
    let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(deletion.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    assert!(repo.save_lock.try_lock().is_err());
    resume.send(()).unwrap();
    assert!(complete(deletion).await.is_err());
    assert_eq!(snapshot(&repo).await, before);
    drop(repo);

    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);
    // An actual filesystem write failure also restores all memory and disk.
    {
        let stage = file.0.with_added_extension("stage");
        let _ = tokio::fs::remove_dir_all(&stage).await;
        tokio::fs::write(&stage, b"block").await.unwrap();
    }
    assert!(repo.delete_realm(&realm, &"tenant".into()).await.is_err());
    assert_eq!(snapshot(&repo).await, before);
    tokio::fs::remove_file(file.0.with_added_extension("stage"))
        .await
        .unwrap();
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);

    repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
    let expected = serde_json::to_value(seeded_store(true)).unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, expected);
    repo.create_realm(
        &"new-tenant".into(),
        &realm,
        "https://new.example.com",
        None,
    )
    .await
    .unwrap();
    let mut expected = seeded_store(true);
    expected
        .realm_tenants
        .insert("realm".into(), "new-tenant".into());
    expected
        .realm_issuers
        .insert("realm".into(), "https://new.example.com".into());
    assert_eq!(
        snapshot(&repo).await,
        serde_json::to_value(expected).unwrap()
    );
    drop(repo);
}

#[tokio::test]
async fn realm_deletion_waits_for_save_lock_before_mutating_store() {
    let (_file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    let before = snapshot(&repo).await;
    let guard = repo.save_lock.lock().await;
    let realm: RealmId = "realm".into();
    let tenant: TenantId = "tenant".into();
    let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(deletion.as_mut()).await;
    assert_eq!(snapshot(&repo).await, before);
    drop(guard);
    complete(deletion).await.unwrap();
}

#[tokio::test]
async fn realm_deletion_interval_keeps_accepted_cleanup_dirty_until_flush_succeeds() {
    // Set the mode directly to avoid starting a background task that retains
    // the file/process lock beyond the lifetime of this deterministic test.
    let (file, mut repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.flush_store().await.unwrap();
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(60));
    repo.delete_realm(&"realm".into(), &"tenant".into())
        .await
        .unwrap();
    let expected = serde_json::to_value(seeded_store(true)).unwrap();
    assert_eq!(snapshot(&repo).await, expected);
    assert!(repo.dirty.load(Ordering::Acquire));
    {
        let stage = file.0.with_added_extension("stage");
        let _ = tokio::fs::remove_dir_all(&stage).await;
        tokio::fs::write(&stage, b"block").await.unwrap();
    }
    assert!(repo.flush().await.is_err());
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_eq!(snapshot(&repo).await, expected);
    tokio::fs::remove_file(file.0.with_added_extension("stage"))
        .await
        .unwrap();
    repo.flush().await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, expected);
}

#[tokio::test]
async fn realm_deletion_file_rechecks_tenant_under_lock_after_id_reuse() {
    let (file, repo) = TestFile::new().await;
    *repo.store.write().await = seeded_store(false);
    repo.delete_realm(&"realm".into(), &"tenant".into())
        .await
        .unwrap();
    repo.create_realm(
        &"tenant-b".into(),
        &"realm".into(),
        "https://replacement.example",
        None,
    )
    .await
    .unwrap();
    // Seed the full live-state inventory for B, not just the replacement root.
    let mut replacement = seeded_store(false);
    replacement
        .realm_tenants
        .insert("realm".into(), "tenant-b".into());
    replacement
        .realm_issuers
        .insert("realm".into(), "https://replacement.example".into());
    *repo.store.write().await = replacement;
    repo.flush_store().await.unwrap();
    let before = snapshot(&repo).await;
    // Queue a stale A request behind the exclusive save lock. A must validate
    // the tenant inside the critical section, before any removal or flush.
    let guard = repo.save_lock.lock().await;
    let realm = "realm".into();
    let tenant = "tenant".into();
    let mut stale = Box::pin(repo.delete_realm(&realm, &tenant));
    assert_pending(stale.as_mut()).await;
    drop(guard);
    complete(stale).await.unwrap();
    assert_eq!(snapshot(&repo).await, before);
    drop(repo);
    let repo = file.reopen().await;
    assert_eq!(snapshot(&repo).await, before);
    repo.delete_realm(&realm, &"tenant-b".into()).await.unwrap();
    assert_eq!(
        snapshot(&repo).await,
        serde_json::to_value(seeded_store(true)).unwrap()
    );
}
