use super::*;

#[tokio::test]
async fn test_sql_workload_identity_ownership() {
    let repo = sql_repo().await;
    support::assert_workload_identity_ownership(&repo).await;
}

#[tokio::test]
async fn test_file_workload_identity_ownership() {
    let path = std::env::temp_dir().join(format!(
        "qid-file-workload-identity-{}.json",
        ulid::Ulid::new()
    ));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_workload_identity_ownership(&repo).await;
}

#[tokio::test]
async fn test_sql_workload_identity_delete_scope() {
    let repo = sql_repo().await;
    support::assert_workload_identity_delete_scope(&repo).await;
}

#[tokio::test]
async fn test_file_workload_identity_delete_scope() {
    let path = std::env::temp_dir().join(format!(
        "qid-file-workload-delete-{}.json",
        ulid::Ulid::new()
    ));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");

    support::assert_workload_identity_delete_scope(&repo).await;
}
