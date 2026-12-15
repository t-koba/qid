#![allow(clippy::unwrap_used)]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::{
    error::QidError,
    models::Client,
    tenant::RealmId,
    util::{hex_encode_lower, now_seconds},
};
use qid_storage::{
    ClientRepository, DcrInitialAccessTokenUse, FileRepository, RealmRepository, SqlRepository,
};
use sqlx::{
    AssertSqlSafe, ConnectOptions, Connection, PgConnection, SqlSafeStr, migrate::Migration,
    postgres::PgConnectOptions,
};
use std::{borrow::Cow, future::Future, num::NonZeroU32};

const PREDECESSOR_VERSION: i64 = 20261204000001;
const PREDECESSOR_CHECKSUM: &str = "65cccda33ff3bd3a7d08de1cecc5c962b5876c7f180a52cfb76648dd2627f8a09e8ba75b1b922705b12f85e6e92f18b3";
const PREDECESSOR_CRLF_CHECKSUM: &str = "149ecf5dc64dee80242e871e4011218215c28af1d3f366df531d4ae6c7fc16122eb7a827d966b1ed88ad8645c557c11f";
const LEGACY_EXPIRY: &str = "00000000000000000001";
const INSERT_LEGACY_USE: &str = "INSERT INTO dcr_initial_access_token_uses (fingerprint, expires_at, registrations) VALUES ('legacy-fingerprint', $1, 1)";
const FIRST_CONFLICT_TOKEN_BYTE: u8 = 12;

fn client(id: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": id, "realm_id": "realm", "client_id": id, "client_type": "public",
        "redirect_uris": [], "grant_types": [],
    }))
    .unwrap()
}

fn token_use(byte: u8, expires_at: u64) -> Option<DcrInitialAccessTokenUse> {
    Some(DcrInitialAccessTokenUse {
        fingerprint: [byte; 32],
        expires_at,
        limit: NonZeroU32::MIN,
    })
}

fn migrator_before_dcr_zero_registration() -> sqlx::migrate::Migrator {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.migrations = Cow::Owned(
        migrator
            .iter()
            .filter(|migration| migration.version <= PREDECESSOR_VERSION)
            .cloned()
            .collect(),
    );
    let migration = migrator.migrations.to_mut().last_mut().unwrap();
    assert_eq!(migration.version, PREDECESSOR_VERSION);
    assert_eq!(
        hex_encode_lower(&migration.checksum),
        PREDECESSOR_CHECKSUM,
        "an applied SQLx migration must keep its published checksum"
    );
    *migration = Migration::new(
        migration.version,
        migration.description.clone(),
        migration.migration_type,
        AssertSqlSafe(migration.sql.as_str().replace('\n', "\r\n")).into_sql_str(),
        migration.no_tx,
    );
    assert_eq!(
        hex_encode_lower(&migration.checksum),
        PREDECESSOR_CRLF_CHECKSUM
    );
    migrator
}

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

async fn upgrade_and_retain_first_conflict(url: &str) -> u64 {
    let repo = SqlRepository::connect(url).await.unwrap();
    let before = repo.migration_plan().await.unwrap();
    assert!(before.ready, "{before:?}");
    assert_eq!(before.current_version, Some(PREDECESSOR_VERSION));
    let predecessor = before.applied.last().unwrap();
    assert_eq!(
        predecessor.checksum_hex.as_deref(),
        Some(PREDECESSOR_CRLF_CHECKSUM)
    );
    assert_eq!(
        predecessor.expected_checksum_hex.as_deref(),
        Some(PREDECESSOR_CHECKSUM)
    );
    assert!(!before.pending.is_empty());

    let (first, second) = tokio::join!(repo.migrate(), repo.migrate());
    first.unwrap();
    second.unwrap();
    let after = repo.migration_plan().await.unwrap();
    assert!(after.ready, "{after:?}");
    assert!(after.pending.is_empty());
    assert_eq!(after.applied[..before.applied.len()], before.applied);
    for migration in &after.applied[before.applied.len()..] {
        assert_eq!(migration.checksum_hex, migration.expected_checksum_hex);
    }

    repo.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let expires_at = now_seconds() + 600;
    first_conflict(&repo, expires_at).await;
    repo.close().await;
    expires_at
}

async fn single_success(a: &impl ClientRepository, b: &impl ClientRepository, expiry: u64) {
    let first = client("first");
    let second = client("second");
    let usage = token_use(1, expiry);
    let (left, right) = tokio::join!(
        a.create_client_with_dcr_iat_use(&first, usage),
        b.create_client_with_dcr_iat_use(&second, usage),
    );
    assert!(matches!(
        (left, right),
        (Ok(()), Err(QidError::Unauthorized { .. })) | (Err(QidError::Unauthorized { .. }), Ok(()))
    ));
    let realm = RealmId::from("realm");
    assert_eq!(a.list_clients(&realm).await.unwrap().len(), 1);
}

async fn cleanup_contract(repo: &impl ClientRepository, expiry: u64) {
    let realm = RealmId::from("realm");
    let incumbent = repo.list_clients(&realm).await.unwrap().pop().unwrap();
    let use2 = token_use(2, expiry);
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&incumbent, use2).await,
        Err(QidError::Conflict { .. })
    ));
    repo.create_client_with_dcr_iat_use(&client("third"), use2)
        .await
        .unwrap();
    repo.create_client_with_dcr_iat_use(&client("later"), token_use(3, u64::MAX))
        .await
        .unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(expiry - 1, 1)
            .await
            .unwrap(),
        0
    );
    for expected in [1, 1, 0] {
        assert_eq!(
            repo.cleanup_expired_dcr_iat_uses(expiry, 1).await.unwrap(),
            expected
        );
    }
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(u64::MAX, 1)
            .await
            .unwrap(),
        1
    );
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("expired"), token_use(4, now_seconds()))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    assert_eq!(repo.list_clients(&realm).await.unwrap().len(), 3);
}

async fn shared_pool_first_use_conflict_and_success(repo: &SqlRepository, early: u64, later: u64) {
    let incumbent = client("race-held");
    let fresh = client("race-fresh");
    repo.create_client(&incumbent).await.unwrap();
    let (conflict, success) = tokio::join!(
        repo.create_client_with_dcr_iat_use(&incumbent, token_use(5, later)),
        repo.create_client_with_dcr_iat_use(&fresh, token_use(5, early)),
    );
    assert!(
        matches!(conflict, Err(QidError::Conflict { .. })),
        "{conflict:?}"
    );
    success.unwrap();
    assert_retained_until(repo, early, later).await;
}

#[tokio::test]
async fn dcr_iat_usage_is_atomic_across_sqlite_pools_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("shared.db").display());
    let a = SqlRepository::connect(&url).await.unwrap();
    a.migrate().await.unwrap();
    a.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let b = SqlRepository::connect(&url).await.unwrap();
    let expiry = now_seconds() + 600;
    single_success(&a, &b, expiry).await;
    cleanup_contract(&a, expiry).await;
    shared_pool_first_use_conflict_and_success(&a, expiry, expiry + 600).await;
    a.close().await;
    b.close().await;
}

#[tokio::test]
async fn dcr_iat_file_usage_is_atomic_durable_and_cleanup_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("store.json");
    let path = file.to_str().unwrap();
    let expiry = now_seconds() + 600;
    let repo = FileRepository::new(path).await.unwrap();
    single_success(&repo, &repo, expiry).await;
    drop(repo);

    let repo = FileRepository::new(path).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("after-reopen"), token_use(1, expiry))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    cleanup_contract(&repo, expiry).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(u64::MAX, 1)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dcr_iat_usage_is_atomic_on_postgres_shared_pools() {
    with_postgres_schema(|url| async move {
        let a = SqlRepository::connect(&url).await.unwrap();
        a.migrate().await.unwrap();
        a.create_realm(
            &"tenant".into(),
            &RealmId::from("realm"),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let b = SqlRepository::connect(&url).await.unwrap();
        let expiry = now_seconds() + 600;
        single_success(&a, &b, expiry).await;
        cleanup_contract(&a, expiry).await;
        shared_pool_first_use_conflict_and_success(&a, expiry, expiry + 600).await;
        a.close().await;
        b.close().await;
    })
    .await;
}

// Pause the winning repository transaction in an AFTER trigger, before commit.
// Observe the actual blocker chain, not elapsed time or task scheduling.
async fn blocked_by(tx: &mut sqlx::PgTransaction<'_>, pid: i32) -> i32 {
    loop {
        if let Some(waiter) = sqlx::query_scalar(
            "SELECT pid FROM pg_locks WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(pid)
        .fetch_optional(&mut **tx)
        .await
        .unwrap()
        {
            return waiter;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn overlap<A, B>(
    control: &mut PgConnection,
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> (A, B) {
    let mut gate = control.begin().await.unwrap();
    let pid = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtext(current_schema()))",
    )
    .fetch_one(&mut *gate)
    .await
    .unwrap();
    tokio::pin!(first, second);
    let winner = tokio::select! {
        pid = blocked_by(&mut gate, pid) => pid,
        _ = &mut first => panic!("first operation finished before the commit barrier"),
    };
    tokio::select! {
        _ = blocked_by(&mut gate, winner) => (),
        _ = &mut second => panic!("second operation did not wait for the registration lock"),
    }
    gate.commit().await.unwrap();
    tokio::join!(first, second)
}

#[tokio::test]
async fn postgres_registration_deletion_serializes_access_token_issuance() {
    use std::time::Duration;
    use tokio::time::timeout;

    // Keep the body deadline inside the spawned fixture so teardown runs on timeout.
    timeout(
        Duration::from_secs(60),
        with_postgres_schema(|url| async move {
            timeout(Duration::from_secs(40), registration_overlap(&url))
                .await
                .unwrap_or_else(|_| panic!("registration overlap timed out"));
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("PostgreSQL registration fence fixture timed out"));
}

async fn registration_overlap(url: &str) {
    use qid_storage::{TokenRepository, UserRepository};
    use std::time::Duration;
    use tokio::time::timeout;

    let issuer = SqlRepository::connect(url).await.unwrap();
    issuer.migrate().await.unwrap();
    let remover = SqlRepository::connect(url).await.unwrap();
    let mut control = PgConnection::connect(url).await.unwrap();
    let realm = RealmId::from("realm");
    issuer
        .create_realm(&"tenant".into(), &realm, "https://id.example.com", None)
        .await
        .unwrap();
    issuer
        .create_user(&qid_core::models::User {
            id: "user".into(),
            realm_id: "realm".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE FUNCTION hold_commit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM pg_advisory_xact_lock(hashtext(current_schema()));
                RETURN NULL;
            END; $$;
            CREATE TRIGGER hold_insert AFTER INSERT ON access_tokens
                FOR EACH ROW WHEN (NEW.jti = 'insert-first') EXECUTE FUNCTION hold_commit();
            CREATE TRIGGER hold_delete AFTER DELETE ON clients
                FOR EACH ROW WHEN (OLD.id = 'delete-first') EXECUTE FUNCTION hold_commit();",
    )
    .execute(&mut control)
    .await
    .unwrap();

    // Without FOR KEY SHARE, a predicate-only insert could see the uncommitted
    // deletion's old row and finish before the barrier opens. Without the early
    // FOR UPDATE, DELETE itself may still wait, but the sweep has missed the insert.
    for id in ["insert-first", "delete-first"] {
        issuer.create_client(&client(id)).await.unwrap();
        let token = serde_json::from_value(serde_json::json!({
            "jti": id, "user_id": "user", "client_id": id, "client_registration_id": id,
            "realm_id": "realm", "scopes": ["read"], "expires_at": now_seconds() + 600,
            "revoked": false, "issued_at": now_seconds(),
        }))
        .unwrap();
        let insert = issuer.create_access_token(&token);
        let delete = remover.delete_client(&realm, id);
        let expected = if id == "insert-first" {
            let (inserted, deleted) = timeout(
                Duration::from_secs(10),
                overlap(&mut control, insert, delete),
            )
            .await
            .unwrap_or_else(|_| panic!("insert-first lock chain"));
            inserted.unwrap();
            deleted.unwrap();
            vec![1]
        } else {
            let (deleted, inserted) = timeout(
                Duration::from_secs(10),
                overlap(&mut control, delete, insert),
            )
            .await
            .unwrap_or_else(|_| panic!("delete-first lock chain"));
            deleted.unwrap();
            assert!(matches!(inserted, Err(QidError::Conflict { .. })));
            vec![]
        };
        assert!(issuer.list_clients(&realm).await.unwrap().is_empty());
        let revoked: Vec<i32> = sqlx::query_scalar(
            "SELECT revoked::integer FROM access_tokens WHERE client_registration_id = $1",
        )
        .bind(id)
        .fetch_all(&mut control)
        .await
        .unwrap();
        assert_eq!(revoked, expected, "{id}");
    }
    control.close().await.unwrap();
    issuer.close().await;
    remover.close().await;
}

async fn with_postgres_schema<F>(test: impl FnOnce(String) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let url = match std::env::var("QID_TEST_POSTGRES_URL") {
        Ok(url) => url,
        Err(std::env::VarError::NotPresent) => {
            eprintln!("skipping PostgreSQL DCR test: QID_TEST_POSTGRES_URL is unset");
            return;
        }
        Err(_) => panic!("QID_TEST_POSTGRES_URL must be valid Unicode"),
    };
    assert!(url.starts_with("postgres://") || url.starts_with("postgresql://"));
    let options: PgConnectOptions = url
        .parse()
        .unwrap_or_else(|_| panic!("QID_TEST_POSTGRES_URL must be a valid PostgreSQL URL"));
    let mut issuer = PgConnection::connect_with(&options).await.unwrap();
    let schema = format!("dcr_iat_{}", ulid::Ulid::new().to_string().to_lowercase());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut issuer)
        .await
        .unwrap();
    let mut repo_url = options.to_url_lossy();
    repo_url
        .query_pairs_mut()
        .append_pair("options", &format!("-c search_path={schema}"));
    // Drop the schema even if a test assertion panics.
    let result = tokio::spawn(test(repo_url.into())).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&mut issuer)
        .await
        .unwrap();
    issuer.close().await.unwrap();
    result.unwrap();
}

fn token_use_limit(byte: u8, expires_at: u64, limit: u32) -> Option<DcrInitialAccessTokenUse> {
    Some(DcrInitialAccessTokenUse {
        fingerprint: [byte; 32],
        expires_at,
        limit: NonZeroU32::new(limit).unwrap(),
    })
}

/// Same verified `jti` with different valid `exp` values shares one quota entry.
/// An exhausted same-`jti` token still extends the row to the later `exp` without
/// consuming a registration; cleanup at the old `exp` retains the extended row
/// until the later `exp`.
async fn expiry_is_retention(repo: &impl ClientRepository, early: u64, later: u64) {
    // Fresh grant with the fingerprint at the early expiry.
    repo.create_client_with_dcr_iat_use(&client("ret-first"), token_use(9, early))
        .await
        .unwrap();
    // Same fingerprint with a later valid expiry cannot exceed the single quota.
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("ret-second"), token_use(9, later))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    // The exhausted attempt extended the row: cleanup at the old expiry keeps it.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(early, 10).await.unwrap(),
        0
    );
    // Still exhausted at the later expiry; exhaustion consumed nothing new.
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("ret-third"), token_use(9, later))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
    // A conflicting valid token with an even later expiry still extends the row
    // without consuming a registration and reports `Conflict`.
    let latest = later + 600;
    let incumbent = client("ret-first");
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&incumbent, token_use(9, latest))
            .await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(later, 10).await.unwrap(),
        0,
        "cleanup at the superseded expiry must retain the extended row"
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(latest, 10).await.unwrap(),
        1,
        "cleanup at the latest observed expiry removes the row"
    );
    // After the row is gone, a fresh grant has its own quota; keep it so reopen
    // tests can prove the new row and count survive.
    repo.create_client_with_dcr_iat_use(&client("ret-after"), token_use(13, latest))
        .await
        .unwrap();
}

/// A conflicting valid token extends the expiry without consuming a registration,
/// so a later distinct client with the same fingerprint still has quota left.
async fn conflict_extends_without_consuming(repo: &impl ClientRepository, early: u64, later: u64) {
    repo.create_client_with_dcr_iat_use(&client("con-first"), token_use_limit(10, early, 2))
        .await
        .unwrap();
    // Duplicate client with a later expiry conflicts yet extends the row.
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("con-first"), token_use_limit(10, later, 2))
            .await,
        Err(QidError::Conflict { .. })
    ));
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(early, 10).await.unwrap(),
        0,
        "conflict must have extended the row past the old expiry"
    );
    // The conflict consumed nothing: a distinct second client still succeeds.
    repo.create_client_with_dcr_iat_use(&client("con-second"), token_use_limit(10, later, 2))
        .await
        .unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(&client("con-third"), token_use_limit(10, later, 2))
            .await,
        Err(QidError::Unauthorized { .. })
    ));
}

async fn first_conflict(repo: &impl ClientRepository, later: u64) {
    let incumbent = client("dup-held");
    repo.create_client(&incumbent).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(
            &incumbent,
            token_use(FIRST_CONFLICT_TOKEN_BYTE, later)
        )
        .await,
        Err(QidError::Conflict { .. })
    ));
}

async fn shorter_success_after_first_conflict(
    repo: &impl ClientRepository,
    early: u64,
    later: u64,
) {
    // The first conflict uses no quota. Success must increment from zero
    // without shortening retention to this token's earlier expiry.
    repo.create_client_with_dcr_iat_use(
        &client("dup-fresh"),
        token_use(FIRST_CONFLICT_TOKEN_BYTE, early),
    )
    .await
    .unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(
            &client("dup-over-quota"),
            token_use(FIRST_CONFLICT_TOKEN_BYTE, early)
        )
        .await,
        Err(QidError::Unauthorized { .. })
    ));
    assert_retained_until(repo, early, later).await;
}

async fn assert_retained_until(repo: &impl ClientRepository, early: u64, later: u64) {
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(early, 10).await.unwrap(),
        0,
        "the shorter success must not erase the conflict's later expiry"
    );
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(later, 10).await.unwrap(),
        1
    );
}

#[tokio::test]
async fn dcr_iat_expiry_is_retention_not_key_sqlite() {
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite:{}", dir.path().join("retention.db").display());
    let repo = SqlRepository::connect(&url).await.unwrap();
    repo.migrate().await.unwrap();
    repo.create_realm(
        &"tenant".into(),
        &RealmId::from("realm"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    let base = now_seconds() + 600;
    first_conflict(&repo, base + 600).await;
    shorter_success_after_first_conflict(&repo, base, base + 600).await;
    expiry_is_retention(&repo, base, base + 600).await;
    // Drain the retention row so the next phase observes only its own fingerprint.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 1200, 10)
            .await
            .unwrap(),
        1
    );
    conflict_extends_without_consuming(&repo, base + 1800, base + 2400).await;
    repo.close().await;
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

#[tokio::test]
async fn dcr_iat_expiry_is_retention_not_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("retention.json");
    let path = file.to_str().unwrap();
    let repo = FileRepository::new(path).await.unwrap();
    let base = now_seconds() + 600;
    first_conflict(&repo, base + 600).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    shorter_success_after_first_conflict(&repo, base, base + 600).await;
    expiry_is_retention(&repo, base, base + 600).await;
    // The extended row survives a reopen with its later expiry and count.
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert!(matches!(
        repo.create_client_with_dcr_iat_use(
            &client("ret-reopen-blocked"),
            token_use(13, base + 600)
        )
        .await,
        Err(QidError::Unauthorized { .. })
    ));
    // Drain the retention row so the next phase observes only its own fingerprint.
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 1200, 10)
            .await
            .unwrap(),
        1
    );
    conflict_extends_without_consuming(&repo, base + 1800, base + 2400).await;
    drop(repo);
    let repo = FileRepository::new(path).await.unwrap();
    assert_eq!(
        repo.cleanup_expired_dcr_iat_uses(base + 2400, 10)
            .await
            .unwrap(),
        1
    );
}
