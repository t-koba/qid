use super::super::*;
use super::support::*;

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
async fn email_confirmation_rolls_back_on_failure_and_finishes_after_cancellation() {
    let (file, repo) = TestFile::new().await;
    let challenge = verification_challenge();
    repo.create_user(&User {
        id: challenge.user_id.clone(),
        realm_id: challenge.realm_id.clone(),
        email: Some(challenge.address.clone()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_ciam_verification_challenge(&challenge)
        .await
        .unwrap();
    let realm = "test".into();
    for fail in [true, false] {
        let (reached, resume) = pause_next_write(&repo, fail);
        let mut attempt = Box::pin(repo.confirm_ciam_email_verification(
            &realm,
            &challenge.id,
            &challenge.user_id,
            &challenge.code_hash,
            150,
            3,
        ));
        assert_pending(attempt.as_mut()).await;
        complete(reached).await.unwrap();
        assert!(repo.store.try_read().is_err());
        if fail {
            resume.send(()).unwrap();
            assert!(complete(attempt).await.is_err());
        } else {
            drop(attempt);
            resume.send(()).unwrap();
            drop(complete(repo.save_lock.lock()).await);
        }
        let persisted = decode_current_store_bytes(&tokio::fs::read(&file.0).await.unwrap());
        let live = repo.store.read().await;
        for store in [&persisted, &*live] {
            let row = &store.ciam_verification_challenges[&challenge.id];
            assert_eq!(row.attempt_count, u32::from(!fail));
            assert_eq!(row.consumed_at_epoch_seconds, (!fail).then_some(150));
            assert_eq!(store.users[&challenge.user_id].email_verified, !fail);
        }
    }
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
