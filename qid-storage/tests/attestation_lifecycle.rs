//! File/SQLite attestation lifecycle via the shared repository-level contract
//! in `support/attestation.rs`.
//!
//! The same scenario runs against PostgreSQL in `postgres_attestation.rs`
//! with owned-database setup, so every backend answers attestation, expiry,
//! audit and cascade questions the same way.

mod support;

#[tokio::test]
async fn file_and_sqlite_attestation_lifecycle() {
    let dir = tempfile::tempdir().expect("create attestation lifecycle directory");
    let file_path = dir.path().join("store.json");
    for url in [
        file_path.display().to_string(),
        format!("sqlite:{}", dir.path().join("store.db").display()),
    ] {
        let repo = qid_storage::AnyRepository::connect(&url)
            .await
            .expect("connect attestation repository failed");
        let ctx = support::attestation::AttestationCtx {
            tenant: "tenant".to_string(),
            realm: "r".to_string(),
            peer: "peer".to_string(),
            user: "u".to_string(),
            user_v: "v".to_string(),
            user_w: "w".to_string(),
            audit_prefix: String::new(),
        };
        support::attestation::assert_attestation_lifecycle(&repo, &ctx).await;
    }
}
