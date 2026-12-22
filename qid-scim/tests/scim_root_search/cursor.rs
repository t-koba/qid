use super::*;

#[tokio::test]
async fn file_root_search_cursor_survives_deletions_before_anchor() {
    let dir = std::env::temp_dir().join(format!("qid-root-mutation-{}", ulid::Ulid::new()));
    let path = dir.join("store.json");
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    assert_cursor_after_deletion(repo).await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sql_root_search_cursor_survives_deletions_before_anchor() {
    let fixture = SqliteTestDb::setup().await;
    assert_cursor_after_deletion(fixture.repo.clone()).await;
    fixture.cleanup().await;
}
