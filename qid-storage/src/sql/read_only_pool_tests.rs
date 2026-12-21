use super::{read_only_pool_options, sqlite_read_only_url, validate_read_only_sqlite_journal};

#[test]
fn sqlite_pool_pins_single_connection_for_repository_lifetime() {
    // Auditor seq1120: the reaper defaults (idle 10min, lifetime 30min)
    // must not close the sole read-only SQLite connection while the
    // repository is live, or the exclusive lock is lost.
    let options = read_only_pool_options(true);
    assert_eq!(options.get_max_connections(), 1);
    assert_eq!(options.get_min_connections(), 1);
    assert_eq!(options.get_idle_timeout(), None);
    assert_eq!(options.get_max_lifetime(), None);
}

#[test]
fn postgres_read_only_pool_keeps_shared_defaults() {
    // No behavior change for the mutating connect or Postgres
    // read-only: the shared pool reaping stays in place there.
    let options = read_only_pool_options(false);
    assert_eq!(options.get_max_connections(), 10);
    assert_eq!(options.get_min_connections(), 0);
    assert!(options.get_idle_timeout().is_some());
    assert!(options.get_max_lifetime().is_some());
}

#[tokio::test]
async fn replacement_connection_is_journal_validated() {
    // Every connection the read-only SQLite pool opens (including a
    // replacement for a dropped connection) runs the same
    // exclusive-lock plus journal validation as the eager open, so a
    // pool opened directly against a WAL-swapped file — bypassing the
    // file preflight exactly as a replacement would — still fails
    // before any `-wal`/`-shm` sidecar is created.
    sqlx::any::install_default_drivers();
    let fixture = tempfile::tempdir().expect("create pool fixture dir");

    let rollback = fixture.path().join("rollback.db");
    let rollback_url = format!("sqlite:{}?mode=rwc", rollback.display());
    let seed = sqlx::sqlite::SqlitePool::connect(&rollback_url)
        .await
        .expect("seed rollback database");
    sqlx::query("CREATE TABLE ro_fixture (value INTEGER)")
        .execute(&seed)
        .await
        .expect("create rollback fixture table");
    seed.close().await;

    let wal = fixture.path().join("wal.db");
    let wal_url = format!("sqlite:{}?mode=rwc", wal.display());
    let wal_seed = sqlx::sqlite::SqlitePool::connect(&wal_url)
        .await
        .expect("seed WAL database");
    sqlx::query("PRAGMA journal_mode=WAL")
        .fetch_one(&wal_seed)
        .await
        .expect("enable WAL mode");
    sqlx::query("CREATE TABLE ro_fixture (value INTEGER)")
        .execute(&wal_seed)
        .await
        .expect("create WAL fixture table");
    wal_seed.close().await;
    for suffix in ["-wal", "-shm"] {
        let sidecar = std::path::PathBuf::from(format!("{}{suffix}", wal.display()));
        if sidecar.exists() {
            std::fs::remove_file(&sidecar).expect("remove clean WAL sidecar");
        }
    }

    // A rollback-journal file opens and serves through the same
    // options a replacement connection would use.
    let rollback_ro = sqlite_read_only_url(&rollback_url).expect("rewrite rollback url");
    let rollback_pool = read_only_pool_options(true)
        .connect(&rollback_ro)
        .await
        .expect("rollback pool must open");
    let served = rollback_pool.acquire().await;
    // Bound the close: a healthy pool drains at once, and bounding it
    // keeps a pool regression a fast failure instead of a hung test.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), rollback_pool.close()).await;
    assert!(
        served.is_ok(),
        "rollback pool must serve a connection, got {:?}",
        served.err()
    );

    // A WAL file must never yield a usable connection even though the
    // file preflight was bypassed by connecting directly: the pool
    // keeps refusing the replacement until checkout fails. The refusal
    // surfaces as a checkout failure (the pool retries the rejected
    // connection until the acquire timeout).
    let wal_ro = sqlite_read_only_url(&wal_url).expect("rewrite WAL url");
    // Every pool await is time-bounded: refusal must be prompt, and
    // the pool is dropped without awaiting close (close can wait on
    // the maintenance loop that keeps retrying the refused connection).
    match tokio::time::timeout(
        std::time::Duration::from_secs(20),
        read_only_pool_options(true).connect(&wal_ro),
    )
    .await
    {
        Err(_elapsed) => panic!("WAL pool connect must fail promptly, not hang"),
        Ok(Err(error)) => {
            assert!(
                error.to_string().contains("WAL") || error.to_string().contains("timed out"),
                "WAL refusal must name the mode or surface the connect timeout, got {error}"
            );
        }
        Ok(Ok(pool)) => {
            let acquired =
                tokio::time::timeout(std::time::Duration::from_secs(20), pool.acquire()).await;
            assert!(
                matches!(acquired, Ok(Err(_)) | Err(_)),
                "WAL replacement connection must be refused, got {acquired:?}"
            );
        }
    }
    for suffix in ["-wal", "-shm"] {
        assert!(
            !std::path::PathBuf::from(format!("{}{suffix}", wal.display())).exists(),
            "journal validation must not create a {suffix} sidecar"
        );
    }

    // The shared validation behind `after_connect` names the refusal.
    {
        use sqlx::Connection as _;
        let mut probe = sqlx::AnyConnection::connect(&wal_ro)
            .await
            .expect("open WAL probe connection");
        let error = validate_read_only_sqlite_journal(&mut probe)
            .await
            .expect_err("WAL probe must be refused");
        assert!(
            error.to_string().contains("WAL"),
            "WAL refusal must name the unsupported mode, got {error}"
        );
    }
}
