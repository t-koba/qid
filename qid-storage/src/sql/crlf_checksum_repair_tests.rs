use sqlx::{AssertSqlSafe, SqlSafeStr, migrate::Migration};

use super::{MIGRATOR, SqlRepository};

fn crlf_checksum(source: &Migration) -> Vec<u8> {
    let normalized = source.sql.as_str().replace("\r\n", "\n");
    let crlf = normalized.replace('\n', "\r\n");
    Migration::new(
        source.version,
        source.description.clone(),
        source.migration_type,
        AssertSqlSafe(crlf).into_sql_str(),
        source.no_tx,
    )
    .checksum
    .as_ref()
    .to_vec()
}

#[tokio::test]
async fn crlf_applied_checksum_is_rewritten_once_on_migrate() {
    let dir = tempfile::tempdir().expect("create migration fixture dir");
    let database = dir.path().join("crlf.db");
    std::fs::File::create(&database).expect("create migration fixture database");
    let url = format!("sqlite:{}", database.display());

    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("initial migration");
    repo.close().await;

    let source = MIGRATOR.migrations.last().expect("latest migration");
    let version = source.version;
    let canonical: Vec<u8> = source.checksum.as_ref().to_vec();
    let legacy = crlf_checksum(source);
    assert_ne!(legacy, canonical);

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query("UPDATE _sqlx_migrations SET checksum = ?1 WHERE version = ?2")
        .bind(&legacy)
        .bind(version)
        .execute(&pool)
        .await
        .expect("record legacy CRLF checksum");
    pool.close().await;

    let repo = SqlRepository::connect(&url)
        .await
        .expect("reconnect fixture database");
    // The legacy form diverges in the plan until migrate rewrites it.
    let diverged = repo.migration_plan().await.expect("read plan");
    assert_eq!(diverged.divergent.len(), 1);
    repo.migrate().await.expect("repair migration");

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("reconnect fixture pool");
    let repaired: Vec<u8> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = ?1")
            .bind(version)
            .fetch_one(&pool)
            .await
            .expect("read repaired checksum");
    assert_eq!(repaired, canonical);
    pool.close().await;

    let plan = repo.migration_plan().await.expect("read repaired plan");
    assert!(plan.ready);
    assert!(plan.divergent.is_empty());
    repo.close().await;
}

#[tokio::test]
async fn non_crlf_checksum_divergence_is_not_repaired() {
    let dir = tempfile::tempdir().expect("create migration fixture dir");
    let database = dir.path().join("divergent.db");
    std::fs::File::create(&database).expect("create migration fixture database");
    let url = format!("sqlite:{}", database.display());

    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect fixture database");
    repo.migrate().await.expect("initial migration");
    let version = MIGRATOR
        .migrations
        .last()
        .expect("latest migration")
        .version;
    repo.close().await;

    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("connect fixture pool");
    sqlx::query("UPDATE _sqlx_migrations SET checksum = ?1 WHERE version = ?2")
        .bind(vec![0u8; 48])
        .bind(version)
        .execute(&pool)
        .await
        .expect("corrupt checksum");
    pool.close().await;

    let repo = SqlRepository::connect(&url)
        .await
        .expect("reconnect fixture database");
    assert!(matches!(
        repo.migrate().await,
        Err(sqlx::migrate::MigrateError::VersionMismatch(v)) if v == version
    ));
    repo.close().await;
}
