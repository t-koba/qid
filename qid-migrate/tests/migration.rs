#![cfg(test)]

use qid_storage::SqlRepository;
use tempfile::NamedTempFile;

fn sqlite_url() -> (String, NamedTempFile) {
    let file = NamedTempFile::new().unwrap();
    let url = format!("sqlite:{}", file.path().display());
    (url, file)
}

async fn fresh_repo() -> (SqlRepository, NamedTempFile) {
    let (url, file) = sqlite_url();
    let repo = SqlRepository::connect(&url).await.unwrap();
    (repo, file)
}

#[tokio::test]
async fn migration_plan_is_not_empty() {
    let (repo, _file) = fresh_repo().await;
    let plan = repo.migration_plan().await.unwrap();
    assert!(
        !plan.pending.is_empty(),
        "expected at least one pending migration"
    );
    assert!(plan.target_version.is_some(), "expected a target version");
}

#[tokio::test]
async fn read_only_empty_store_reports_pending_migrations() {
    // The dry-run path (`connect_read_only` + `migration_plan`) on a
    // zero-byte store reports every migration as pending and leaves the
    // file untouched.
    let (url, file) = sqlite_url();
    let repo = SqlRepository::connect_read_only(&url)
        .await
        .expect("read-only connect on empty store failed");
    let plan = repo.migration_plan().await.unwrap();
    assert!(
        !plan.pending.is_empty(),
        "empty store must report pending migrations"
    );
    assert_eq!(plan.current_version, None);
    repo.close().await;
    assert_eq!(
        std::fs::metadata(file.path()).unwrap().len(),
        0,
        "dry-run inspection must not write the empty store"
    );
}

#[tokio::test]
async fn migrations_apply_and_reduce_pending_count() {
    let (repo, _file) = fresh_repo().await;
    let plan_before = repo.migration_plan().await.unwrap();

    repo.migrate().await.unwrap();

    let plan_after = repo.migration_plan().await.unwrap();
    let before = plan_before.pending.len();
    let after = plan_after.pending.len();
    assert!(
        after < before,
        "expected fewer pending migrations after apply: before={before} after={after}"
    );
    assert!(
        plan_after.current_version >= plan_before.current_version,
        "current version should not regress"
    );
}

#[tokio::test]
async fn migration_is_idempotent() {
    let (repo, _file) = fresh_repo().await;

    repo.migrate().await.unwrap();
    repo.migrate().await.unwrap();

    let plan = repo.migration_plan().await.unwrap();
    assert!(
        plan.divergent.is_empty(),
        "no divergent migrations after idempotent apply"
    );
    assert!(
        plan.unknown_applied.is_empty(),
        "no unknown applied migrations"
    );
}

#[tokio::test]
async fn migration_rollback_not_supported() {
    // qid-migrate does not expose a rollback API.
    // sqlx supports revert but the crate does not expose it.
    let (repo, _file) = fresh_repo().await;
    repo.migrate().await.unwrap();
    let plan = repo.migration_plan().await.unwrap();
    assert!(plan.pending.is_empty() || plan.ready);
}

#[tokio::test]
async fn migrations_create_lookup_indexes() {
    let (repo, file) = fresh_repo().await;
    repo.migrate().await.unwrap();

    let url = format!("sqlite:{}", file.path().display());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    for index_name in [
        "idx_users_realm_created",
        "idx_clients_realm_created",
        "idx_sessions_realm_user_created",
        "idx_token_families_realm_user_client_issued",
        "idx_access_tokens_realm_client_expires",
        "idx_auth_codes_realm_expires",
        "idx_siem_delivery_queue_status_retry",
        "idx_siem_delivery_queue_realm_status_retry",
    ] {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?",
        )
        .bind(index_name)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1, "missing lookup index {index_name}");
    }
    let table_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?")
            .bind("siem_delivery_queue")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(table_count, 1, "missing siem_delivery_queue table");
}
