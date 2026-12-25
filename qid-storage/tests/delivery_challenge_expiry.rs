#![cfg(test)]

//! Exact expiry boundaries are shared contracts for delivered challenges.
use qid_storage::{FileRepository, SqlRepository};

#[path = "support/delivery_challenge_expiry.rs"]
mod delivery_challenge_expiry;
#[path = "support/sqlite_schema.rs"]
mod sqlite_schema;

#[tokio::test]
async fn file_delivery_challenge_expiry_contract() {
    let dir = std::env::temp_dir().join(format!("qid-delivery-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    delivery_challenge_expiry::contract(&repo, &ulid::Ulid::new().to_string()).await;
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sqlite_delivery_challenge_expiry_contract() {
    let dir = std::env::temp_dir().join(format!("qid-delivery-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("store.db");
    sqlite_schema::copy_schema_template(&db).await;
    let repo = SqlRepository::connect(&format!("sqlite:{}", db.display()))
        .await
        .unwrap();
    delivery_challenge_expiry::contract(&repo, &ulid::Ulid::new().to_string()).await;
    repo.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}
