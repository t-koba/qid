use super::*;

#[tokio::test]
async fn sql_user_deletion_cleans_only_owned_authentication_state() {
    let suffix = match std::env::var("QID_SQLITE_CLEANUP_SUFFIX") {
        Ok(suffix) => {
            assert!(
                !suffix.is_empty()
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                "QID_SQLITE_CLEANUP_SUFFIX must contain only ASCII alphanumerics and hyphens"
            );
            suffix
        }
        Err(std::env::VarError::NotPresent) => ulid::Ulid::new().to_string(),
        Err(_) => panic!("QID_SQLITE_CLEANUP_SUFFIX is not valid Unicode"),
    };
    let path = std::env::temp_dir().join(format!("qid-user-deletion-{suffix}.db"));
    assert!(!path.try_exists().unwrap(), "test database already exists");
    let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    repo.migrate().await.unwrap();
    seed(&repo).await;
    let audit = repo.list_audit_events(None, 10).await.unwrap();
    repo.delete_user("target", None).await.unwrap();
    assert_deleted(&repo).await;
    assert_eq!(
        serde_json::to_value(repo.list_audit_events(None, 10).await.unwrap()).unwrap(),
        serde_json::to_value(audit).unwrap()
    );
    repo.delete_user("target", None).await.unwrap();
    assert_deleted(&repo).await;
    repo.close().await;
    #[cfg(windows)]
    let diagnostic_ok = windows_sqlite_cleanup_diagnostic::capture(&path);
    std::fs::remove_file(path).unwrap();
    // Capture failure must fail the test, but must never bypass its first deletion.
    #[cfg(windows)]
    assert!(diagnostic_ok, "Windows cleanup diagnostic failed");
}

#[tokio::test]
async fn file_user_deletion_persists_only_owned_authentication_cleanup() {
    let path = std::env::temp_dir().join(format!("qid-user-deletion-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    seed(&repo).await;
    let audit = repo.list_audit_events(None, 10).await.unwrap();
    repo.delete_user("target", None).await.unwrap();
    assert_deleted(&repo).await;
    drop(repo);
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_deleted(&repo).await;
    assert_eq!(
        serde_json::to_value(repo.list_audit_events(None, 10).await.unwrap()).unwrap(),
        serde_json::to_value(audit).unwrap()
    );
    repo.delete_user("target", None).await.unwrap();
    assert_deleted(&repo).await;
    drop(repo);
    std::fs::remove_file(path).unwrap();
}
