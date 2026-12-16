#![cfg(test)]

use qid_storage::AnyRepository;
use qid_storage::prelude::*;

/// Closing an SQL repository must release its pool so the same file can be
/// reopened without locking, with committed rows intact.
#[tokio::test]
async fn any_repository_sql_close_releases_pool_and_reopens() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let url = format!("sqlite:{}?mode=rwc", dir.path().join("close.db").display());
    let repo = AnyRepository::connect(&url)
        .await
        .expect("repository should connect");
    repo.create_realm(&"tenant".into(), &"r".into(), "https://r.example.com", None)
        .await
        .expect("realm should persist before close");
    repo.close().await.expect("repository should close");

    let reopened = AnyRepository::connect(&url)
        .await
        .expect("closed SQL store should reopen");
    let issuer = reopened
        .get_realm_issuer(&"r".into())
        .await
        .expect("realm lookup should succeed");
    assert_eq!(issuer.as_deref(), Some("https://r.example.com"));
    reopened.close().await.expect("repository should close");
}

/// Closing a file repository flushes it before dropping the store, with rows intact.
#[tokio::test]
async fn any_repository_file_close_flushes_rows() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("store.json");
    let url = path.to_str().expect("valid store path").to_owned();
    let repo = AnyRepository::connect(&url)
        .await
        .expect("repository should connect");
    repo.create_realm(&"tenant".into(), &"r".into(), "https://r.example.com", None)
        .await
        .expect("realm should persist before close");
    repo.close()
        .await
        .expect("repository should flush and close");

    let reopened = AnyRepository::connect(&url)
        .await
        .expect("closed file store should reopen");
    let issuer = reopened
        .get_realm_issuer(&"r".into())
        .await
        .expect("realm lookup should succeed");
    assert_eq!(issuer.as_deref(), Some("https://r.example.com"));
    reopened.close().await.expect("repository should close");
}
