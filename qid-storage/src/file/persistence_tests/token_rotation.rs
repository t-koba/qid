use super::super::*;
use super::support::*;

async fn rotate(repo: &FileRepository, id: &str, old: &str, new: &str) -> QidResult<()> {
    let token = AccessToken {
        jti: id.into(),
        family_id: Some(id.into()),
        user_id: "user".into(),
        client_id: "client".into(),
        client_registration_id: Some("client".into()),
        realm_id: "test".into(),
        scopes: vec![],
        audience: vec![],
        resource: vec![],
        authorization_details: None,
        cnf: None,
        auth_time: None,
        acr: None,
        amr: vec![],
        nonce: None,
        sender_constraint: None,
        pairwise_subject: None,
        token_format: qid_core::models::TokenFormat::Jwt,
        expires_at: 200,
        revoked: false,
        issued_at: 100,
    };
    repo.rotate_refresh_token(&token, old, new).await
}

#[tokio::test]
async fn failed_rotation_cannot_leak_into_another_save() {
    let (file, repo) = TestFile::new().await;
    repo.create_token_family(&family("rotating", "old"), None)
        .await
        .unwrap();
    repo.create_token_family(&family("unrelated", "other"), None)
        .await
        .unwrap();
    let (reached, resume) = pause_next_write(&repo, true);
    let mut rotation = Box::pin(rotate(&repo, "rotating", "old", "tentative"));
    assert_pending(rotation.as_mut()).await;
    complete(reached).await.unwrap();
    drop(rotation);

    // Cancellation must not publish the staged hash to readers or later saves.
    let mut reader = Box::pin(repo.get_token_family("rotating"));
    let mut unrelated = Box::pin(repo.revoke_token_family("unrelated", "test"));
    let mut revoke = Box::pin(repo.revoke_token_family("rotating", "test"));
    assert_pending(reader.as_mut()).await;
    assert_pending(unrelated.as_mut()).await;
    assert_pending(revoke.as_mut()).await;
    resume.send(()).unwrap();
    assert_eq!(
        complete(reader)
            .await
            .unwrap()
            .unwrap()
            .current_refresh_hash,
        "old"
    );
    complete(unrelated).await.unwrap();
    complete(revoke).await.unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "rotating", "old").await;
    assert!(
        reopened
            .get_access_token("rotating")
            .await
            .unwrap()
            .is_none()
    );
    for id in ["rotating", "unrelated"] {
        assert!(
            reopened
                .get_token_family(id)
                .await
                .unwrap()
                .unwrap()
                .revoked
        );
    }
}

#[tokio::test]
async fn selector_expiry_survives_reopen_rotation_and_cleanup_failure() {
    let (file, repo) = TestFile::new().await;
    let mut grant = family("selected", "old");
    grant.userinfo_verified_claims = Some(serde_json::from_str("{}").unwrap());
    let (reached, resume) = fail_next_flush(&repo);
    let mut create = Box::pin(repo.create_token_family(&grant, None));
    assert_pending(create.as_mut()).await;
    complete(reached).await.unwrap();
    resume.send(()).unwrap();
    assert!(complete(create).await.is_err());
    assert!(repo.get_token_family(&grant.id).await.unwrap().is_none());
    repo.create_token_family(&grant, None).await.unwrap();
    drop(repo);
    let repo = file.reopen().await;
    let tmp = file.0.with_added_extension("stage");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::write(&tmp, b"block").unwrap();
    assert!(rotate(&repo, "selected", "old", "next").await.is_err());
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
    repo.create_token_family(&grant, None).await.unwrap();
    repo.delete_user(&grant.user_id, None).await.unwrap();
    grant.refresh_expires_at = 300;
    repo.create_token_family(&grant, None).await.unwrap();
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
    repo.create_token_family(&family("same", "old"), None)
        .await
        .unwrap();
    let mut replacement = family("same", "replacement");
    replacement.user_id = "replacement-user".to_string();
    {
        let (reached, resume) = fail_next_flush(&repo);
        let rotation = rotate(&repo, "same", "old", "tentative");
        tokio::pin!(rotation);
        assert_pending(rotation.as_mut()).await;
        reached.await.unwrap();
        let create = repo.create_token_family(&replacement, None);
        tokio::pin!(create);
        assert_pending(create.as_mut()).await;

        resume.send(()).unwrap();
        assert!(complete(rotation).await.is_err());
        assert_family(&repo, "same", "old").await;
        assert!(matches!(
            complete(create).await,
            Err(QidError::Storage { .. })
        ));
    }
    assert_family(&repo, "same", "old").await;
    // The refused creation leaves the incumbent usable for a real rotation.
    rotate(&repo, "same", "old", "next").await.unwrap();
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "same", "next").await;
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
    repo.create_token_family(&family("interval", "old"), None)
        .await
        .unwrap();
    // Exercise Interval save behavior with manually driven flushes, without
    // spawning a perpetual background flusher that would retain the process lock.
    repo.flush_mode = FileFlushMode::Interval(Duration::from_secs(3600));
    let (reached, resume) = fail_next_flush(&repo);
    {
        // Neither interval create nor rotation should wait for save_lock.
        let _guard = repo.save_lock.lock().await;
        complete(repo.create_token_family(&family("interval-second", "replacement"), None))
            .await
            .unwrap();
        complete(rotate(&repo, "interval-second", "replacement", "new"))
            .await
            .unwrap();
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new").await;
    {
        let flush = repo.flush();
        tokio::pin!(flush);
        assert_pending(flush.as_mut()).await;
        reached.await.unwrap();
        resume.send(()).unwrap();
        assert!(complete(flush).await.is_err());
    }
    assert!(repo.dirty.load(Ordering::Acquire));
    assert_family(&repo, "interval-second", "new").await;
    complete(repo.flush()).await.unwrap();
    assert!(!repo.dirty.load(Ordering::Acquire));
    drop(repo);
    let reopened = file.reopen().await;
    assert_family(&reopened, "interval-second", "new").await;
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
