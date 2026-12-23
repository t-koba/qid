use super::*;

#[tokio::test]
async fn dcr_iat_zero_registration_migration_upgrades_predecessor_checksum() {
    let predecessor = migrator_before_dcr_zero_registration();
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("predecessor.db");
    std::fs::File::create(&database).unwrap();
    let url = format!("sqlite:{}", database.display());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    predecessor.run(&pool).await.unwrap();
    sqlx::query(INSERT_LEGACY_USE)
        .bind(LEGACY_EXPIRY)
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let expires_at = upgrade_and_retain_first_conflict(&url).await;

    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    let legacy: (String, i64) = sqlx::query_as(
        "SELECT expires_at, registrations FROM dcr_initial_access_token_uses WHERE fingerprint = 'legacy-fingerprint'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(legacy, (LEGACY_EXPIRY.to_owned(), 1));
    let retention_fingerprint = URL_SAFE_NO_PAD.encode([FIRST_CONFLICT_TOKEN_BYTE; 32]);
    let retention: (String, i64) = sqlx::query_as(
        "SELECT expires_at, registrations FROM dcr_initial_access_token_uses WHERE fingerprint = ?",
    )
    .bind(retention_fingerprint)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(retention.0, format!("{expires_at:020}"));
    assert_eq!(retention.1, 0);
    let index_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_dcr_iat_uses_expires_at'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(index_count, 1);
    pool.close().await;
}

#[tokio::test]
async fn dcr_iat_zero_registration_migration_upgrades_predecessor_checksum_postgres() {
    with_postgres_schema(|url| async move {
        let mut predecessor = migrator_before_dcr_zero_registration();
        // Replay the historical PostgreSQL SQL without changing the source
        // checksums recorded by SQLx.
        const EPOCH_DEFAULT: &str = "FLOOR(EXTRACT(EPOCH FROM NOW()))::BIGINT";
        for migration in predecessor.migrations.to_mut() {
            migration.sql = sqlx::AssertSqlSafe(
                migration
                    .sql
                    .as_str()
                    .replace("PRAGMA foreign_keys = off;", "")
                    .replace("\r\n", "\n")
                    .replace("PRAGMA foreign_keys = on;", "")
                    .replace("DATETIME", "BIGINT")
                    .replace("CURRENT_TIMESTAMP", EPOCH_DEFAULT)
                    .replace("strftime('%s', 'now')", EPOCH_DEFAULT)
                    .replace("substr(external_id, 1, 128) COLLATE BINARY", "substr(external_id, 1, 128) COLLATE \"C\"")
                    .replace(
                        "LOWER(hostname) FROM custom_domains\n    GROUP BY LOWER(hostname) HAVING",
                        "LOWER(hostname COLLATE \"C\") FROM custom_domains\n    GROUP BY LOWER(hostname COLLATE \"C\") HAVING",
                    )
                    .replace(
                        "ON custom_domains (LOWER(hostname));",
                        "ON custom_domains (LOWER(hostname COLLATE \"C\"));",
                    ),
            )
            .into_sql_str();
        }
        let pool = sqlx::PgPool::connect(&url).await.unwrap();
        predecessor.run(&pool).await.unwrap();
        sqlx::query(INSERT_LEGACY_USE)
            .bind(LEGACY_EXPIRY)
            .execute(&pool)
            .await
            .unwrap();

        let expires_at = upgrade_and_retain_first_conflict(&url).await;
        for (fingerprint, expected) in [
            ("legacy-fingerprint".to_owned(), (LEGACY_EXPIRY.to_owned(), 1)),
            (URL_SAFE_NO_PAD.encode([FIRST_CONFLICT_TOKEN_BYTE; 32]), (format!("{expires_at:020}"), 0)),
        ] {
            let usage: (String, i64) = sqlx::query_as(
                "SELECT expires_at, registrations FROM dcr_initial_access_token_uses WHERE fingerprint = $1",
            )
            .bind(&fingerprint)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(usage, expected, "row for {fingerprint}");
        }
        let index: String = sqlx::query_scalar(
            "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema()
             AND tablename = 'dcr_initial_access_token_uses' AND indexname = 'idx_dcr_iat_uses_expires_at'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(index.ends_with("(expires_at, fingerprint)"), "{index}");
        pool.close().await;
    })
    .await;
}

#[tokio::test]
async fn dcr_iat_migration_merges_legacy_expiry_buckets() {
    use sqlx::{Connection, SqliteConnection};

    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("migration.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    let mut conn = SqliteConnection::connect(&url).await.unwrap();
    sqlx::query(
        "CREATE TABLE dcr_initial_access_token_uses (
            expires_at TEXT NOT NULL CHECK (length(expires_at) = 20),
            fingerprint TEXT NOT NULL,
            registrations BIGINT NOT NULL CHECK (registrations BETWEEN 1 AND 4294967295),
            PRIMARY KEY (expires_at, fingerprint)
        )",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    let fingerprint = URL_SAFE_NO_PAD.encode([42; 32]);
    let early = now_seconds() + 600;
    let later = early + 600;
    for (expiry, registrations) in [(early, 1_i64), (later, 2_i64)] {
        sqlx::query(
            "INSERT INTO dcr_initial_access_token_uses (expires_at, fingerprint, registrations) VALUES ($1, $2, $3)",
        )
        .bind(format!("{expiry:020}"))
        .bind(&fingerprint)
        .bind(registrations)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    conn.close().await.unwrap();

    repo.migrate().await.unwrap();
    repo.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let use_record = Some(DcrInitialAccessTokenUse {
        fingerprint: [42; 32],
        expires_at: later,
        limit: NonZeroU32::new(3).unwrap(),
    });
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("migration-blocked"), use_record)
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    assert!(
        repo.list_clients(&RealmId::from("realm"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(early, 10).await.unwrap(),
        0
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(later, 10).await.unwrap(),
        1
    );
    repo.close().await;
}
