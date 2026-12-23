use super::*;

#[tokio::test]
async fn sql_failed_user_deletion_rolls_back_authentication_cleanup() {
    let path = std::env::temp_dir().join(format!("qid-auth-rollback-{}.db", ulid::Ulid::new()));
    let url = format!("sqlite:{}", path.display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    seed(&repo).await;
    let pool = sqlx::AnyPool::connect(&url).await.unwrap();
    sqlx::raw_sql("CREATE TRIGGER block_deletion BEFORE DELETE ON users BEGIN SELECT RAISE(ABORT, 'test failure'); END;")
        .execute(&pool).await.unwrap();
    assert!(repo.delete_user("target", None).await.is_err());
    assert!(repo.get_user_by_id("target").await.unwrap().is_some());
    assert!(repo.get_session("target").await.unwrap().is_some());
    for id in ["direct", "session-linked", "survivor"] {
        assert!(repo.get_authorization_code(id).await.unwrap().is_some());
        assert!(repo.get_token_family(id).await.unwrap().is_some());
    }
    for id in [
        "direct",
        "direct-other-family",
        "family-linked",
        "session-family-linked",
        "survivor",
        "non-user",
        "unowned",
    ] {
        assert!(repo.get_access_token(id).await.unwrap().is_some());
    }
    for id in ["target", "survivor", "pending"] {
        assert!(
            repo.get_device_authorization_grant(id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repo.get_backchannel_authentication_grant(id)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(
        repo.get_webauthn_credentials("target").await.unwrap().len(),
        1
    );
    assert!(repo.get_totp_credential("target").await.unwrap().is_some());
    assert!(repo.get_device("target").await.unwrap().is_some());
    pool.close().await;
    repo.close().await;
    std::fs::remove_file(path).unwrap();
}
