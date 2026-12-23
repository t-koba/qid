use super::*;

#[tokio::test]
async fn dcr_iat_usage_is_atomic_across_sqlite_pools_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("shared.db").display());
    let a = SqlRepository::connect(&url).await.unwrap();
    a.migrate().await.unwrap();
    a.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let b = SqlRepository::connect(&url).await.unwrap();
    let expiry = now_seconds() + 600;
    single_success(&a, &b, expiry).await;
    cleanup_contract(&a, expiry).await;
    shared_pool_first_use_conflict_and_success(&a, expiry, expiry + 600).await;
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn dcr_iat_file_usage_is_atomic_durable_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let path = file.to_str().unwrap();
    let expiry = now_seconds() + 600;
    let repo = FileRepository::new(path).await.unwrap();
    single_success(&repo, &repo, expiry).await;
    drop(repo);

    let repo = FileRepository::new(path).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("after-reopen"), token_use(1, expiry))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    cleanup_contract(&repo, expiry).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(u64::MAX, 1)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dcr_iat_usage_is_atomic_on_postgres_shared_pools() {
    with_postgres_schema(|url| async move {
        let a = SqlRepository::connect(&url).await.unwrap();
        a.migrate().await.unwrap();
        a.create_realm(
            &"tenant".into(),
            &RealmId::from("realm"),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let b = SqlRepository::connect(&url).await.unwrap();
        let expiry = now_seconds() + 600;
        single_success(&a, &b, expiry).await;
        cleanup_contract(&a, expiry).await;
        shared_pool_first_use_conflict_and_success(&a, expiry, expiry + 600).await;
        a.close().await;
        b.close().await;
    })
    .await;
}
