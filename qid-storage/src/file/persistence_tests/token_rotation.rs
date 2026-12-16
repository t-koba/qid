use super::super::*;
use super::support::*;

#[tokio::test]
async fn failed_rotation_cannot_leak_into_another_save() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("rotating", "old", Some(200)))
        .await
        .unwrap();
    repo.create_token_family(&family("unrelated", "other", None))
        .await
        .unwrap();
    repo.create_token_family(&family("saved-first", "first", None))
        .await
        .unwrap();
    {
        let guard = repo.save_lock.lock().await;
        let (mutated, resume_rotation) = pause_next_rotation(&repo);
        // Tokio's mutex is FIFO: queue an unrelated writer's save first, then
        // poll rotation. Correct rotation waits before mutating; the old order
        // would already mutate and enter the rotation hook while guard is held.
        let first_save = repo.revoke_token_family("saved-first", "test");
        tokio::pin!(first_save);
        assert_pending(first_save.as_mut()).await;
        let rotation =
            repo.update_token_family_refresh_hash("rotating", "test", "old", "tentative", 300);
        tokio::pin!(rotation);
        assert_pending(rotation.as_mut()).await;
        drop(guard);
        complete(first_save).await.unwrap();
        assert_pending(rotation.as_mut()).await;
        mutated.await.unwrap();

        // Inspect the file, not live state: with mutation before save_lock the
        // unrelated save above would have persisted the tentative refresh fields.
        let persisted: Store =
            serde_json::from_slice(&tokio::fs::read(&file.0).await.unwrap()).unwrap();
        let saved_family = &persisted.token_families["rotating"];
        assert_eq!(saved_family.current_refresh_hash, "old");
        assert_eq!(saved_family.refresh_expires_at, Some(200));
        assert!(persisted.token_families["saved-first"].revoked);

        // Arm failure only after the unrelated save has completed, so it cannot
        // consume the one-shot intended for rotation's persistence attempt.
        let (reached, resume) = fail_next_flush(&repo);
        resume_rotation.send(()).unwrap();
        assert_pending(rotation.as_mut()).await;
        reached.await.unwrap();
        assert!(repo.save_lock.try_lock().is_err());
        // Reads are not isolated from tentative state; only persistence is.
        assert_family(&repo, "rotating", "tentative", Some(300)).await;

        let unrelated = repo.revoke_token_family("unrelated", "test");
        let revocation = repo.revoke_token_family("rotating", "test");
        tokio::pin!(unrelated, revocation);
        assert_pending(unrelated.as_mut()).await;
        assert_pending(revocation.as_mut()).await;
        assert!(
            repo.get_token_family("unrelated")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
        assert!(
            repo.get_token_family("rotating")
                .await
                .unwrap()
                .unwrap()
                .revoked
        );

        // Force rollback itself to yield: ownership must extend past the failed
        // flush until it can reacquire store and restore just the two fields.
        let reader = repo.store.read().await;
        resume.send(()).unwrap();
        assert_pending(rotation.as_mut()).await;
        assert!(repo.save_lock.try_lock().is_err());
        drop(reader);
        let error = complete(rotation).await.unwrap_err();
        assert!(error.to_string().contains("injected persistence failure"));
        // Rollback happens before waiting saves can acquire the lock.
        assert_family(&repo, "rotating", "old", Some(200)).await;
        complete(unrelated).await.unwrap();
        complete(revocation).await.unwrap();
    }
    assert_family(&repo, "rotating", "old", Some(200)).await;
    for id in ["saved-first", "unrelated"] {
        assert!(repo.get_token_family(id).await.unwrap().unwrap().revoked);
    }
    assert!(
        repo.get_token_family("rotating")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "rotating", "old", Some(200)).await;
    assert!(
        reopened
            .get_token_family("saved-first")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .get_token_family("rotating")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
    assert!(
        reopened
            .get_token_family("unrelated")
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[tokio::test]
async fn selector_expiry_survives_reopen_rotation_and_cleanup_failure() {
    let (file, repo) = TestFile::new().await;
    let mut grant = family("selected", "old", Some(200));
    grant.userinfo_verified_claims = Some(serde_json::from_str("{}").unwrap());
    repo.create_token_family(&grant).await.unwrap();
    drop(repo);
    let repo = file.reopen().await;
    let tmp = file.0.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::write(&tmp, b"block").unwrap();
    assert!(
        repo.update_token_family_refresh_hash("selected", "test", "old", "next", 300)
            .await
            .is_err()
    );
    assert!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .is_err()
    );
    assert!(
        repo.get_token_family("selected")
            .await
            .unwrap()
            .unwrap()
            .userinfo_verified_claims
            .is_some()
    );
    std::fs::remove_file(tmp).unwrap();
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .unwrap(),
        1
    );
    drop(repo);
    let repo = file.reopen().await;
    assert!(
        repo.get_token_family("selected")
            .await
            .unwrap()
            .unwrap()
            .userinfo_verified_claims
            .is_none()
    );
    // A deleted family must not leave an expiry for a subsequent use of its key.
    grant.id = "reused".into();
    repo.create_token_family(&grant).await.unwrap();
    repo.delete_user(&grant.user_id, None).await.unwrap();
    grant.refresh_expires_at = Some(300);
    repo.create_token_family(&grant).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(200, 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_verified_claims_selectors(300, 1)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn same_id_creation_refuses_after_rotation_rollback() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("same", "old", None))
        .await
        .unwrap();
    let mut replacement = family("same", "replacement", Some(900));
    replacement.user_id = "replacement-user".to_string();
    {
        let (reached, resume) = fail_next_flush(&repo);
        let rotation =
            repo.update_token_family_refresh_hash("same", "test", "old", "tentative", 300);
        tokio::pin!(rotation);
        assert_pending(rotation.as_mut()).await;
        reached.await.unwrap();
        let create = repo.create_token_family(&replacement);
        tokio::pin!(create);
        assert_pending(create.as_mut()).await;
        assert_family(&repo, "same", "tentative", Some(300)).await;
        resume.send(()).unwrap();
        assert!(complete(rotation).await.is_err());
        assert_family(&repo, "same", "old", None).await;
        assert!(matches!(
            complete(create).await,
            Err(QidError::Storage { .. })
        ));
    }
    assert_family(&repo, "same", "old", None).await;
    // The refused creation leaves the incumbent usable for a real rotation.
    repo.update_token_family_refresh_hash("same", "test", "old", "next", 400)
        .await
        .unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "same", "next", Some(400)).await;
    assert_eq!(
        reopened
            .get_token_family("same")
            .await
            .unwrap()
            .unwrap()
            .user_id,
        "user"
    );
}

#[tokio::test]
async fn interval_rotation_marks_dirty_and_survives_flush_failure() {
    let (file, mut repo) = TestFile::new().await;
    repo.create_token_family(&family("interval", "old", None))
        .await
        .unwrap();
    // Exercise Interval save behavior with manually driven flushes, without
    // spawning a perpetual background flusher that would retain the process lock.
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let (reached, resume) = fail_next_flush(&repo);
    {
        // Neither interval create nor rotation should wait for save_lock.
        let _guard = repo.save_lock.lock().await;
        complete(repo.create_token_family(&family("interval-second", "replacement", Some(200))))
            .await
            .unwrap();
        complete(repo.update_token_family_refresh_hash(
            "interval-second",
            "test",
            "replacement",
            "new",
            300,
        ))
        .await
        .unwrap();
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new", Some(300)).await;
    {
        let flush = repo.flush();
        tokio::pin!(flush);
        assert_pending(flush.as_mut()).await;
        reached.await.unwrap();
        resume.send(()).unwrap();
        assert!(complete(flush).await.is_err());
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new", Some(300)).await;
    complete(repo.flush()).await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "interval-second", "new", Some(300)).await;
}

#[tokio::test]
async fn interval_aauth_replay_is_durable_without_flush() {
    // Security-sensitive replay records must survive a crash before the
    // background interval flush: record in `Interval` mode, drop/reopen the
    // repository without any `flush()` call (simulating the crash), and the
    // same tuple must still be present (second record returns `false`).
    let (file, mut repo) = TestFile::new().await;
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let digest = [7u8; 32];
    assert!(
        repo.record_aauth_replay_signature(
            "r",
            "https://ps.example.com",
            "thumb",
            &digest,
            1060,
            1000
        )
        .await
        .unwrap(),
        "fresh replay record accepts"
    );
    // No `flush()` between the record and the reopen: with the durable
    // `flush_store` path the bytes are already on disk.
    drop(repo);
    let reopened = file.reopen().await;
    assert!(
        !reopened
            .record_aauth_replay_signature(
                "r",
                "https://ps.example.com",
                "thumb",
                &digest,
                1060,
                1000
            )
            .await
            .unwrap(),
        "replayed tuple survives reopen without an interval flush"
    );
}
