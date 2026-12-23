#![cfg(test)]

use qid_core::models::{
    AuditEvent, AuthorizationCode, CiamVerificationChallengeRecord, Client, Session, TokenFamily,
    User,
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

fn test_family(id: &str, hash: &str, issued_at: u64, deadline: Option<u64>) -> TokenFamily {
    TokenFamily {
        client_registration_id: Some("client-1".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: "user-1".to_string(),
        client_id: "client-1".to_string(),
        realm_id: "test".to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

use qid_core::test_helpers::sample_cross_realm_client as sample_client;

mod clients;
mod crud;
mod durability;
mod lifecycle;
