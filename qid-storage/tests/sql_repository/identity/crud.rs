use super::*;

#[tokio::test]
async fn test_realm_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-a".into(),
        "https://id.example.com/realms/a",
        Some("Realm A"),
    )
    .await
    .expect("create realm failed");
    let issuer = repo
        .get_realm_issuer(&"realm-a".into())
        .await
        .unwrap()
        .expect("realm not found");
    assert_eq!(issuer, "https://id.example.com/realms/a");
}

#[tokio::test]
async fn reject_corrupt_user_security_fields() {
    let (repo, url) = sql_repo_with_url().await;
    let email = "alice@example.com";
    realm_and_user(&repo, "test", "alice", Some(email)).await;
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    for (verified, failures, deadline) in [(2, 0, 0), (1, 1_i64 << 32, 0), (1, 0, -1)] {
        sqlx::query("UPDATE users SET email_verified=$1, failed_login_attempts=$2, locked_until=$3 WHERE id='alice'")
            .bind(verified).bind(failures).bind(deadline).execute(&pool).await.unwrap();
        assert!(matches!(
            repo.get_user_by_email(&"test".into(), email).await,
            Err(qid_core::QidError::Internal { .. })
        ));
    }
    pool.close().await;
}
