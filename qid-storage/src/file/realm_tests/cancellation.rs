use super::*;

#[tokio::test]
async fn cancelled_immediate_realm_creation_finishes_persist_and_commit() {
    let (file, repo) = TestFile::new().await;
    let mut store = seeded_store(false);
    store.realm_issuers.remove("realm");
    store.realm_tenants.remove("realm");
    *repo.store.write().await = store;
    repo.flush_store().await.unwrap();
    let (reached, resume) = pause_after_rename(&repo);
    let tenant: TenantId = "tenant-b".into();
    let realm: RealmId = "realm".into();
    let mut creation =
        Box::pin(repo.create_realm(&tenant, &realm, "https://new.example.com", None));
    assert_pending(creation.as_mut()).await;
    complete(reached).await.unwrap();
    assert!(repo.store.try_read().is_err());
    assert!(repo.save_lock.try_lock().is_err());
    let disk = decode_current_store_bytes(&tokio::fs::read(&file.0).await.unwrap());
    let mut expected = serde_json::to_value(seeded_store(true)).unwrap();
    expected["realm_tenants"]["realm"] = "tenant-b".into();
    expected["realm_issuers"]["realm"] = "https://new.example.com".into();
    assert_eq!(serde_json::to_value(disk).unwrap(), expected);
    drop(creation);
    resume.send(()).unwrap();
    drop(complete(repo.save_lock.lock()).await);
    assert_eq!(snapshot(&repo).await, expected);
    repo.flush_store().await.unwrap();
    drop(repo);
    assert_eq!(snapshot(&file.reopen().await).await, expected);
}

#[tokio::test]
async fn cancelled_immediate_realm_deletion_finishes_persist_or_rollback() {
    for fail in [false, true] {
        let (file, repo) = TestFile::new().await;
        *repo.store.write().await = seeded_store(false);
        repo.flush_store().await.unwrap();
        let before = serde_json::to_value(seeded_store(false)).unwrap();
        let (reached, resume) = pause_next_write(&repo, fail);
        let realm: RealmId = "realm".into();
        let tenant: TenantId = "tenant".into();
        let mut deletion = Box::pin(repo.delete_realm(&realm, &tenant));
        assert_pending(deletion.as_mut()).await;
        complete(reached).await.unwrap();
        let temp = decode_current_store_bytes(
            &tokio::fs::read(file.0.with_added_extension("stage").join("current.tmp"))
                .await
                .unwrap(),
        );
        assert_eq!(
            serde_json::to_value(temp).unwrap(),
            serde_json::to_value(seeded_store(true)).unwrap()
        );
        drop(deletion);
        assert!(repo.store.try_read().is_err());
        assert!(repo.save_lock.try_lock().is_err());
        resume.send(()).unwrap();
        drop(complete(repo.save_lock.lock()).await);
        let expected = if fail {
            before
        } else {
            serde_json::to_value(seeded_store(true)).unwrap()
        };
        assert_eq!(snapshot(&repo).await, expected);
        drop(repo);
        let repo = file.reopen().await;
        assert_eq!(snapshot(&repo).await, expected);
        if fail {
            repo.delete_realm(&realm, &"tenant".into()).await.unwrap();
            let deleted = serde_json::to_value(seeded_store(true)).unwrap();
            assert_eq!(snapshot(&repo).await, deleted);
        }
        drop(repo);
    }
}
