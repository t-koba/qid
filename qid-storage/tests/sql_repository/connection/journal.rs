use super::super::*;

#[tokio::test]
async fn read_only_connect_never_runs_hot_journal_recovery() {
    use qid_storage::AnyRepository;

    fn be_u32(bytes: &[u8]) -> u32 {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    let fixture = tempfile::Builder::new()
        .prefix("qid_read_only_crash_")
        .tempdir()
        .expect("create crash fixture dir");

    // A real migrated store, so the dry-run open path sees a deployed schema.
    let origin = fixture.path().join("origin.db");
    let origin_url = format!("sqlite:{}?mode=rwc", origin.display());
    let seeded = SqlRepository::connect(&origin_url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded.close().await;

    // Hold an EXCLUSIVE writer with an uncommitted row, then copy the db +
    // journal files while it is held. This SQLite (3.54, no SAFE_APPEND on
    // this VFS) zeroes the journal header's magic + nRec until commit sync
    // (`writeJournalHdr`), and only treats a journal as hot when its first
    // byte is non-zero (`hasHotJournal`). So the raw copy is not yet hot:
    // restore the 12-byte header prefix (magic + record count derived from
    // the intact body) to capture the crash window between the commit-sync
    // header write and commit completion. The page records, checksums,
    // nonce and sizes stay byte-for-byte engine output.
    let writer_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&origin_url)
        .await
        .expect("writer pool failed");
    let mut held = writer_pool.acquire().await.expect("acquire writer");
    sqlx::query("BEGIN EXCLUSIVE")
        .execute(&mut *held)
        .await
        .expect("begin exclusive");
    sqlx::query(
        "INSERT INTO realms (id, tenant_id, issuer) VALUES ('crash-realm', 'crash-tenant', 'https://crash.example.com')",
    )
    .execute(&mut *held)
    .await
    .expect("uncommitted insert");
    let origin_journal = PathBuf::from(format!("{}-journal", origin.display()));
    assert!(
        origin_journal.exists(),
        "exclusive write must leave a rollback journal behind"
    );
    let crash_db = fixture.path().join("crash.db");
    let crash_journal = PathBuf::from(format!("{}-journal", crash_db.display()));
    std::fs::copy(&origin, &crash_db).expect("copy crash db");
    std::fs::copy(&origin_journal, &crash_journal).expect("copy crash journal");
    sqlx::query("ROLLBACK")
        .execute(&mut *held)
        .await
        .expect("rollback writer");
    drop(held);
    writer_pool.close().await;

    let mut journal = std::fs::read(&crash_journal).expect("read crash journal");
    assert!(
        journal[..12].iter().all(|byte| *byte == 0),
        "fixture expects the pre-sync zeroed header prefix"
    );
    let sector = be_u32(&journal[20..24]) as usize;
    let page_size = be_u32(&journal[24..28]) as usize;
    let header_pad = 28_usize.div_ceil(sector) * sector;
    let record_len = 4 + page_size + 4;
    assert_eq!(
        (journal.len() - header_pad) % record_len,
        0,
        "journal body must hold whole page records"
    );
    let records = ((journal.len() - header_pad) / record_len) as u32;
    assert!(records > 0, "crash image must journal at least one page");
    journal[..8].copy_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    journal[8..12].copy_from_slice(&records.to_be_bytes());
    std::fs::write(&crash_journal, &journal).expect("write crash journal");
    let db_snapshot = std::fs::read(&crash_db).expect("snapshot crash db");
    let journal_snapshot = std::fs::read(&crash_journal).expect("snapshot crash journal");

    // Both the explicit creating mode and the default mode are forced
    // read-only by connect_read_only: the open may fail (recovery needed)
    // or succeed read-only with reads refused, but the crash image must
    // stay byte-identical either way and the journal must survive. The
    // image is restored before each form so recovery by one attempt cannot
    // mask writes by the next.
    for url in [
        format!("sqlite:{}?mode=rwc", crash_db.display()),
        format!("sqlite:{}", crash_db.display()),
    ] {
        std::fs::write(&crash_db, &db_snapshot).expect("restore crash db");
        std::fs::write(&crash_journal, &journal_snapshot).expect("restore crash journal");
        if let Ok(repo) = AnyRepository::connect_read_only(&url).await {
            // A read must not trigger recovery either.
            let _ = repo.list_realms().await;
        }
        assert_eq!(
            std::fs::read(&crash_db).expect("re-read crash db"),
            db_snapshot,
            "read-only open with {url} must not mutate the database file"
        );
        assert!(
            crash_journal.exists(),
            "read-only open with {url} must not delete the hot journal"
        );
        assert_eq!(
            std::fs::read(&crash_journal).expect("re-read crash journal"),
            journal_snapshot,
            "read-only open with {url} must not mutate the journal file"
        );
    }

    // A clean store still opens read-only and serves reads through both URL forms.
    for url in [
        format!("sqlite:{}?mode=rwc", origin.display()),
        format!("sqlite:{}", origin.display()),
    ] {
        let repo = AnyRepository::connect_read_only(&url)
            .await
            .expect("clean store must open read-only");
        repo.list_realms()
            .await
            .expect("clean store must serve reads");
    }
}

#[tokio::test]
async fn read_only_connect_accepts_zero_byte_empty_database() {
    // A zero-byte file is a valid empty SQLite database: the read-only
    // open must succeed and report an empty schema (so a migration dry
    // run against a newly provisioned store reports every migration as
    // pending), and it must leave the file byte-identical with no
    // sidecars behind.
    use qid_storage::AnyRepository;

    let fixture = tempfile::tempdir().expect("create empty-db fixture dir");
    let database = fixture.path().join("empty.db");
    std::fs::write(&database, b"").expect("create zero-byte database");

    let repo = SqlRepository::connect_read_only(&format!("sqlite:{}", database.display()))
        .await
        .expect("read-only connect on a zero-byte database must succeed");
    let plan = repo
        .migration_plan()
        .await
        .expect("migration plan must succeed");
    assert!(plan.ready, "empty database plan must be ready: {plan:?}");
    assert_eq!(plan.current_version, None);
    assert!(
        !plan.pending.is_empty(),
        "empty database must report pending migrations"
    );
    assert!(plan.applied.is_empty() && plan.divergent.is_empty());
    repo.close().await;

    assert_eq!(
        std::fs::metadata(&database).expect("stat empty db").len(),
        0,
        "read-only inspection must leave the zero-byte file empty"
    );
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !PathBuf::from(format!("{}{suffix}", database.display())).exists(),
            "read-only inspection must not create a {suffix} sidecar"
        );
    }

    // The AnyRepository boundary accepts it too.
    let any_repo = AnyRepository::connect_read_only(&format!("sqlite:{}", database.display()))
        .await
        .expect("AnyRepository read-only connect on zero-byte database must succeed");
    drop(any_repo);
}

#[tokio::test]
async fn read_only_sqlite_lock_blocks_concurrent_wal_transition() {
    // The read-only SQLite connection validates its journal mode under an
    // exclusive lock and holds that lock while open, so a concurrent
    // writer cannot switch the database to WAL between the file preflight
    // and the open (or afterwards): the transition fails locked and no
    // sidecars appear. Dropping the read-only repository releases the
    // lock and the same transition then succeeds.
    use qid_storage::AnyRepository;
    use std::str::FromStr;

    let fixture = tempfile::tempdir().expect("create lock fixture dir");
    let database = fixture.path().join("lock.db");
    let url = format!("sqlite:{}?mode=rwc", database.display());
    let seeded = SqlRepository::connect(&url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded.close().await;
    let rollback_bytes = std::fs::read(&database).expect("read rollback db");
    assert_eq!(
        rollback_bytes[18], 1,
        "fixture must be rollback-journal mode"
    );
    assert_eq!(
        rollback_bytes[19], 1,
        "fixture must be rollback-journal mode"
    );

    let read_only = AnyRepository::connect_read_only(&url)
        .await
        .expect("read-only connect failed");

    let contender_options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .expect("parse contender url")
        .busy_timeout(std::time::Duration::from_millis(200));
    let contender = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(contender_options)
        .await
        .expect("contender pool failed");
    let transition = sqlx::query_scalar::<_, String>("PRAGMA journal_mode=WAL")
        .fetch_one(&contender)
        .await;
    assert!(
        transition.is_err(),
        "WAL transition must block on the read-only exclusive lock, got {transition:?}"
    );
    contender.close().await;
    for suffix in ["-wal", "-shm"] {
        assert!(
            !PathBuf::from(format!("{}{suffix}", database.display())).exists(),
            "blocked transition must not create a {suffix} sidecar"
        );
    }
    let after_bytes = std::fs::read(&database).expect("re-read db");
    assert_eq!(
        &after_bytes[..20],
        &rollback_bytes[..20],
        "blocked transition must not rewrite the database header"
    );

    // Dropping the read-only repository releases the lock.
    drop(read_only);
    let successor_options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .expect("parse successor url")
        .busy_timeout(std::time::Duration::from_secs(5));
    let successor = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(successor_options)
        .await
        .expect("successor pool failed");
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode=WAL")
        .fetch_one(&successor)
        .await
        .expect("WAL transition must succeed after the read-only lock is released");
    assert_eq!(mode, "wal");
    successor.close().await;
}

#[tokio::test]
async fn read_only_connect_refuses_wal_without_creating_sidecars() {
    use qid_storage::AnyRepository;

    let fixture = tempfile::tempdir().expect("create WAL fixture dir");
    let database = fixture.path().join("wal.db");
    let url = format!("sqlite:{}?mode=rwc", database.display());
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("open WAL fixture");
    sqlx::query("PRAGMA journal_mode=WAL")
        .fetch_one(&pool)
        .await
        .expect("enable WAL mode");
    sqlx::query("CREATE TABLE wal_fixture (value INTEGER)")
        .execute(&pool)
        .await
        .expect("create WAL fixture table");
    pool.close().await;

    let database_bytes = std::fs::read(&database).expect("read WAL database");
    assert_eq!(&database_bytes[..16], b"SQLite format 3\0");
    assert!(
        database_bytes[18] == 2 || database_bytes[19] == 2,
        "fixture must retain the WAL file-format marker"
    );
    let sidecars = [
        PathBuf::from(format!("{}-wal", database.display())),
        PathBuf::from(format!("{}-shm", database.display())),
    ];
    for sidecar in &sidecars {
        if sidecar.exists() {
            std::fs::remove_file(sidecar).expect("remove clean WAL sidecar");
        }
        assert!(!sidecar.exists(), "precondition: sidecars are absent");
    }

    let err = match AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("read-only connect must refuse WAL-mode databases"),
        Err(error) => error,
    };
    assert!(
        err.to_string().contains("WAL databases"),
        "WAL refusal should explain the unsupported mode, got {err}"
    );
    assert_eq!(
        std::fs::read(&database).unwrap(),
        database_bytes,
        "WAL preflight must leave the database byte-identical"
    );
    for sidecar in &sidecars {
        assert!(!sidecar.exists(), "WAL preflight must not create sidecars");
    }
}
