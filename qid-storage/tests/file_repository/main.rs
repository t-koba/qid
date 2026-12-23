#![cfg(test)]

use qid_core::models::{
    AuditEvent, AuthorizationCode, CiamVerificationChallengeRecord, Session, User,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::{
    AnyRepository, FileFlushMode, FileRepository, SiemDeliveryRecord, SiemDeliveryStatus,
    prelude::*,
};
use std::sync::Arc;
use std::time::Duration;

async fn setup() -> Arc<FileRepository> {
    let path = std::env::temp_dir().join(format!("qid_file_test_{}.json", ulid::Ulid::new()));
    setup_at(path).await
}

async fn setup_at(path: std::path::PathBuf) -> Arc<FileRepository> {
    let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
    repo.migrate().await.unwrap();
    qid_storage::RealmRepository::create_realm(
        repo.as_ref(),
        &TenantId::from("tenant-1"),
        &RealmId::from("test"),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo
}

use qid_core::test_helpers::sample_cross_realm_client as sample_client;

mod crud;
mod durability;
mod lifecycle;
