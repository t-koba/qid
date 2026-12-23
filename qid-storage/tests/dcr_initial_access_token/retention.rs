use super::*;

#[tokio::test]
async fn dcr_iat_expiry_is_retention_not_key_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("retention.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    repo.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let base = now_seconds() + 600;
    first_conflict(&repo, base + 600).await;
    shorter_success_after_first_conflict(&repo, base, base + 600).await;
    expiry_is_retention(&repo, base, base + 600).await;
    // Drain the retention row so the next phase observes only its own fingerprint.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 1200, 10)
            .await
            .unwrap(),
        1
    );
    conflict_extends_without_consuming(&repo, base + 1800, base + 2400).await;
    repo.close().await;
}

#[tokio::test]
async fn dcr_iat_expiry_is_retention_not_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("retention.json");
    let path = file.to_str().unwrap();
    let repo = FileRepository::new(path).await.unwrap();
    let base = now_seconds() + 600;
    first_conflict(&repo, base + 600).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    shorter_success_after_first_conflict(&repo, base, base + 600).await;
    expiry_is_retention(&repo, base, base + 600).await;
    // The extended row survives a reopen with its later expiry and count.
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(
            &client("ret-reopen-blocked"),
            token_use(13, base + 600)
        )
        .await,
        Err(QidError::Unauthorized { .. })
    ));
    // Drain the retention row so the next phase observes only its own fingerprint.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 1200, 10)
            .await
            .unwrap(),
        1
    );
    conflict_extends_without_consuming(&repo, base + 1800, base + 2400).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 2400, 10)
            .await
            .unwrap(),
        1
    );
}
