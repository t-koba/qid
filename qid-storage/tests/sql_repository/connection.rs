use super::*;

#[test]
fn sqlite_database_cleanup_removes_stale_sidecars_without_matching_template() {
    let fixture = tempfile::Builder::new()
        .prefix("qid_storage_cleanup_")
        .tempdir()
        .expect("create storage cleanup fixture dir");
    let dir = fixture.path();
    let test_database = dir.join("test_123.db");
    let template = dir.join("schema_template.db");
    // Unit-test binaries keep live databases below a process directory.
    // Namespace cleanup must not recurse into it, even for test_*.db.
    let unit_dir = dir.join(format!("sql_unit_{}", std::process::id()));
    std::fs::create_dir(&unit_dir).expect("create unit-test cleanup fixture dir");
    let unit_database = unit_dir.join("test_0.db");
    for (path, suffixes) in [
        (&test_database, &["", "-wal", "-shm", "-journal"][..]),
        (&template, &["", "-wal", "-shm", "-journal"][..]),
        (&unit_database, &["", "-wal", "-shm", "-journal"][..]),
    ] {
        for suffix in suffixes {
            let mut candidate = path.as_os_str().to_os_string();
            candidate.push(*suffix);
            std::fs::write(PathBuf::from(candidate), b"stale database artifact")
                .expect("write storage cleanup fixture");
        }
    }

    support::clean_storage_test_databases(dir).expect("clean storage test databases");

    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut test_file = test_database.as_os_str().to_os_string();
        test_file.push(suffix);
        assert!(
            !PathBuf::from(test_file).exists(),
            "stale test database file was not removed"
        );
        let mut unit_file = unit_database.as_os_str().to_os_string();
        unit_file.push(suffix);
        assert!(
            PathBuf::from(unit_file).exists(),
            "live unit-test database must not match integration cleanup"
        );
        let mut template_file = template.as_os_str().to_os_string();
        template_file.push(suffix);
        assert!(
            PathBuf::from(template_file).exists(),
            "schema template must not match test database cleanup"
        );
    }
    support::remove_sqlite_database_files(&template).expect("remove storage cleanup template");
    fixture.close().expect("remove storage cleanup fixture dir");

    // A second test thread owns a different namespace and cleans only its own
    // files at thread exit, while this thread's database remains active.
    let live_url = db_url();
    let live = PathBuf::from(live_url.strip_prefix("sqlite:").unwrap());
    std::fs::write(&live, b"active database").unwrap();
    let retired = std::thread::spawn(|| {
        let first_url = db_url();
        let first = PathBuf::from(first_url.strip_prefix("sqlite:").unwrap());
        std::fs::write(&first, b"first database").unwrap();
        let second_url = db_url();
        let second = PathBuf::from(second_url.strip_prefix("sqlite:").unwrap());
        assert_ne!(first, second, "each database must have its own file");
        assert_eq!(std::fs::read(&first).unwrap(), b"first database");
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = first.as_os_str().to_os_string();
            sidecar.push(suffix);
            std::fs::write(PathBuf::from(sidecar), b"owned sidecar").unwrap();
        }
        first
    })
    .join()
    .expect("isolated database owner must clean up successfully");
    assert_ne!(live.parent(), retired.parent());
    assert!(
        !retired.parent().unwrap().exists(),
        "thread exit must remove the database namespace and all sidecars"
    );
    assert_eq!(std::fs::read(&live).unwrap(), b"active database");
}
#[tokio::test]
async fn read_only_connect_accepts_existing_sqlite_url_with_query_options() {
    use qid_storage::AnyRepository;
    let fixture = tempfile::Builder::new()
        .prefix("qid_read_only_url_")
        .tempdir()
        .expect("create fixture dir");
    let db_path = fixture.path().join("store.db");
    // Create + migrate the store through the ordinary mutating connect.
    let url = format!("sqlite:{}?mode=rwc", db_path.display());
    let repo = SqlRepository::connect(&url).await.expect("connect failed");
    repo.migrate().await.expect("migrate failed");
    drop(repo);

    // The same URL form must be accepted by the read-only connect used for
    // dry runs: the existence check must ignore the query string.
    let _read_only = AnyRepository::connect_read_only(&url)
        .await
        .expect("read-only connect with query options failed");

    // A missing store still errors (with the bare path, not the query form).
    let missing = format!(
        "sqlite:{}?mode=rwc",
        fixture.path().join("missing.db").display()
    );
    let err = match AnyRepository::connect_read_only(&missing).await {
        Ok(_) => panic!("missing store must be rejected"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("missing.db") && !err.to_string().contains("missing.db?mode=rwc"),
        "{err}"
    );
}

#[tokio::test]
async fn mutating_connect_honors_non_creating_sqlite_modes() {
    // Reviewer seq 891: mode=ro/rw require an existing database and
    // mode=memory is in-memory; the connect path must not create the
    // bare-path file for them (only default/rwc may create).
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    for mode in ["ro", "rw"] {
        let url = format!("sqlite:{}?mode={mode}", missing.display());
        let result = qid_storage::SqlRepository::connect(&url).await;
        assert!(result.is_err(), "mode={mode} on a missing store must fail");
        assert!(
            !missing.exists(),
            "mode={mode} must not create the store file"
        );
    }
    // Percent-encoded modes must not bypass the guard (reviewer seq 897):
    // SQLite decodes %72 to 'r', so mode=%72w is rw and requires an
    // existing database.
    let encoded = format!("sqlite:{}?mode=%72w", missing.display());
    let result = qid_storage::SqlRepository::connect(&encoded).await;
    assert!(result.is_err(), "mode=%72w on a missing store must fail");
    assert!(!missing.exists(), "encoded rw must not create the file");
    // mode=memory connects (in-memory) and leaves no disk file behind.
    let memory_path = dir.path().join("memory.db");
    let url = format!("sqlite:{}?mode=memory", memory_path.display());
    qid_storage::SqlRepository::connect(&url)
        .await
        .expect("mode=memory connect must succeed in memory");
    assert!(
        !memory_path.exists(),
        "mode=memory must not create a disk file"
    );
}
#[tokio::test]
async fn read_only_connect_rejects_cumulative_memory_target() {
    // Cumulative flags: ANY `mode=memory` pair keeps the URL in-memory even
    // with a later `mode=rw` (the driver never clears `in_memory`). Branch A
    // fails closed on every such target (see
    // `memory_readonly_flag_does_not_block_writes_on_this_stack`): neither
    // the `SqlRepository` rewrite boundary nor the `AnyRepository` precheck
    // opens it, and no disk file is created.
    use qid_core::error::QidError;
    let dir = tempfile::tempdir().unwrap();
    let memory_path = dir.path().join("memory-rw.db");
    let url = format!("sqlite:{}?mode=memory&mode=rw", memory_path.display());
    let err = match qid_storage::SqlRepository::connect_read_only(&url).await {
        Ok(_) => panic!("mode=memory&mode=rw read-only connect must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("in-memory"),
        "memory rejection must name the unsupported target, got: {err}"
    );
    assert!(
        !memory_path.exists(),
        "mode=memory&mode=rw must not create a disk file"
    );
    match qid_storage::AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("AnyRepository read-only connect must fail closed on memory target"),
        Err(QidError::Config { .. }) => {}
        Err(err) => panic!("memory target must be a config error, got: {err:?}"),
    }
    assert!(
        !memory_path.exists(),
        "mode=memory&mode=rw must not create a disk file via AnyRepository"
    );
}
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

#[tokio::test]
async fn sqlite_percent_encoded_filename_resolves_to_decoded_file() {
    // Auditor seq 914: the driver percent-decodes the filename before
    // opening, so `store%20one.db` in the URL addresses the file literally
    // named `store one.db`. The filesystem helpers must agree: creation must
    // materialize the decoded name (never a stray `store%20one.db`), and the
    // dry-run existence check must look at the decoded name.
    use qid_storage::AnyRepository;
    let fixture = tempfile::Builder::new()
        .prefix("qid_encoded_filename_")
        .tempdir()
        .expect("create encoded-filename fixture dir");
    let encoded_url = format!(
        "sqlite:{}/store%20one.db?mode=rwc",
        fixture.path().display()
    );
    let decoded = fixture.path().join("store one.db");
    let literal = fixture.path().join("store%20one.db");
    assert!(!decoded.exists() && !literal.exists());

    let repo = SqlRepository::connect(&encoded_url)
        .await
        .expect("connect with encoded filename failed");
    repo.migrate().await.expect("migrate failed");
    assert!(
        decoded.exists(),
        "mutating connect must create the decoded `store one.db`"
    );
    assert!(
        !literal.exists(),
        "mutating connect must not leave a literal `store%20one.db` behind"
    );
    repo.create_realm(
        &TenantId::from("tenant-encoded"),
        &RealmId::from("realm-encoded"),
        "https://encoded.example.com",
        None,
    )
    .await
    .expect("seed realm failed");
    repo.close().await;

    let read_only = AnyRepository::connect_read_only(&encoded_url)
        .await
        .expect("read-only connect with encoded filename failed");
    assert_eq!(
        read_only
            .get_realm_issuer(&RealmId::from("realm-encoded"))
            .await
            .expect("read realm failed"),
        Some("https://encoded.example.com".to_string())
    );
}

#[tokio::test]
async fn read_only_connect_matches_driver_on_percent_encoded_names() {
    // With `store one.db` present, the encoded URL opens read-only. A stray
    // literal `store%20one.db` alone must not satisfy the existence check,
    // since the driver would open the decoded name instead.
    use qid_storage::AnyRepository;
    let fixture = tempfile::Builder::new()
        .prefix("qid_encoded_exists_")
        .tempdir()
        .expect("create encoded-exists fixture dir");
    let encoded_url = format!(
        "sqlite:{}/store%20one.db?mode=rwc",
        fixture.path().display()
    );
    let decoded = fixture.path().join("store one.db");
    let literal = fixture.path().join("store%20one.db");

    std::fs::write(&literal, b"stray literal file").expect("write stray file");
    assert!(
        !decoded.exists(),
        "fixture must start without the decoded file"
    );
    let err = match AnyRepository::connect_read_only(&encoded_url).await {
        Ok(_) => panic!("stray literal file must not satisfy the existence check"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("store one.db"),
        "error must name the decoded file: {err}"
    );
    std::fs::remove_file(&literal).expect("remove stray file");

    // Seed a minimal valid store through the mutating connect so the dry-run
    // open below has a deployed schema to read.
    let seeded = SqlRepository::connect(&encoded_url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded.close().await;
    assert!(
        !literal.exists(),
        "seeding must not recreate the stray literal file"
    );
    AnyRepository::connect_read_only(&encoded_url)
        .await
        .expect("read-only connect with decoded file present failed");
}

#[tokio::test]
async fn read_only_connect_does_not_double_decode_percent_escapes() {
    // Reviewer seq 926: `sqlite:{dir}/a%252fb.db` addresses the file
    // literally named `a%2fb.db` (single decode). A textual read-only rewrite
    // must preserve the still-encoded bytes so the driver decodes exactly
    // once; decoding twice would open `a/b.db` instead.
    use qid_storage::AnyRepository;
    let fixture = tempfile::Builder::new()
        .prefix("qid_double_decode_")
        .tempdir()
        .expect("create double-decode fixture dir");

    // First file: literally `a%2fb.db`, addressed with a doubly-encoded URL.
    let literal_percent = fixture.path().join("a%2fb.db");
    let url_percent = format!("sqlite:{}/a%252fb.db?mode=rwc", fixture.path().display());
    let repo = SqlRepository::connect(&url_percent)
        .await
        .expect("seed percent file failed");
    repo.migrate().await.expect("migrate failed");
    repo.create_realm(
        &TenantId::from("tenant-percent"),
        &RealmId::from("realm-percent"),
        "https://percent.example.com",
        None,
    )
    .await
    .expect("seed realm failed");
    repo.close().await;
    assert!(
        literal_percent.exists(),
        "mutating connect must create the literal `a%2fb.db`"
    );

    // Decoy second file: `a/b.db` in a subdir, with a different marker.
    let subdir = fixture.path().join("a");
    std::fs::create_dir(&subdir).expect("create decoy subdir");
    let decoy = subdir.join("b.db");
    let decoy_url = format!("sqlite:{}?mode=rwc", decoy.display());
    let decoy_repo = SqlRepository::connect(&decoy_url)
        .await
        .expect("seed decoy file failed");
    decoy_repo.migrate().await.expect("migrate decoy failed");
    decoy_repo
        .create_realm(
            &TenantId::from("tenant-decoy"),
            &RealmId::from("realm-decoy"),
            "https://decoy.example.com",
            None,
        )
        .await
        .expect("seed decoy realm failed");
    decoy_repo.close().await;

    // Read-only through the doubly-encoded URL must see the FIRST file.
    let read_only = AnyRepository::connect_read_only(&url_percent)
        .await
        .expect("read-only connect with doubly-encoded name failed");
    assert_eq!(
        read_only
            .get_realm_issuer(&RealmId::from("realm-percent"))
            .await
            .expect("read marker failed"),
        Some("https://percent.example.com".to_string())
    );
    assert_eq!(
        read_only
            .get_realm_issuer(&RealmId::from("realm-decoy"))
            .await
            .expect("read decoy marker failed"),
        None,
        "double-decoded open would have read the decoy `a/b.db`"
    );

    // Same shape for `%2523`: literal `x%23.db` addressed as `x%2523.db`.
    let literal_hash = fixture.path().join("x%23.db");
    let url_hash = format!("sqlite:{}/x%2523.db?mode=rwc", fixture.path().display());
    let repo = SqlRepository::connect(&url_hash)
        .await
        .expect("seed hash file failed");
    repo.migrate().await.expect("migrate failed");
    repo.create_realm(
        &TenantId::from("tenant-hash"),
        &RealmId::from("realm-hash"),
        "https://hash.example.com",
        None,
    )
    .await
    .expect("seed realm failed");
    repo.close().await;
    assert!(
        literal_hash.exists(),
        "mutating connect must create the literal `x%23.db`"
    );
    let read_only = AnyRepository::connect_read_only(&url_hash)
        .await
        .expect("read-only connect with doubly-encoded hash name failed");
    assert_eq!(
        read_only
            .get_realm_issuer(&RealmId::from("realm-hash"))
            .await
            .expect("read marker failed"),
        Some("https://hash.example.com".to_string())
    );
}

#[tokio::test]
async fn mutating_connect_treats_plus_one_escape_as_literal() {
    // Reviewer seq 929a: `%+1` is not a hex pair and must stay literal.
    // The mutating connect creates the literal `store%+1.db`; no file with
    // a 0x01 byte in its name may appear.
    let dir = tempfile::tempdir().expect("create %+1 fixture dir");
    let url = format!("sqlite:{}/store%+1.db?mode=rwc", dir.path().display());
    let repo = SqlRepository::connect(&url)
        .await
        .expect("connect with %+1 name failed");
    repo.migrate().await.expect("migrate failed");
    repo.close().await;
    assert!(
        dir.path().join("store%+1.db").exists(),
        "mutating connect must create the literal `store%+1.db`"
    );
    for entry in std::fs::read_dir(dir.path()).expect("list fixture dir") {
        let entry = entry.expect("read dir entry");
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        assert!(
            !bytes.contains(&0x01),
            "no file with a 0x01 byte may exist: {name:?}"
        );
    }
    // The stray 0x01-named file must specifically not exist.
    assert!(
        !dir.path().join("store\x01.db").exists(),
        "decoded 0x01 file must not exist"
    );
}

#[tokio::test]
async fn connects_reject_invalid_utf8_escapes_without_side_effects() {
    // Reviewer seq 929b: `%FF` decodes to bytes that are not valid UTF-8.
    // Both connects must error, and neither may create files (no U+FFFD
    // stand-in, no bare file).
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create %FF fixture dir");
    let before: Vec<std::ffi::OsString> = std::fs::read_dir(dir.path())
        .expect("list fixture dir")
        .map(|entry| entry.expect("read entry").file_name())
        .collect();
    assert!(before.is_empty(), "fixture must start empty");

    let url = format!("sqlite:{}/bad%FF.db?mode=rwc", dir.path().display());
    assert!(
        SqlRepository::connect(&url).await.is_err(),
        "mutating connect with %FF must fail"
    );
    let after_mut: Vec<std::ffi::OsString> = std::fs::read_dir(dir.path())
        .expect("list fixture dir")
        .map(|entry| entry.expect("read entry").file_name())
        .collect();
    assert!(
        after_mut.is_empty(),
        "mutating %FF connect must not create files: {after_mut:?}"
    );

    assert!(
        AnyRepository::connect_read_only(&url).await.is_err(),
        "read-only connect with %FF must fail cleanly, never panic"
    );
    let after_ro: Vec<std::ffi::OsString> = std::fs::read_dir(dir.path())
        .expect("list fixture dir")
        .map(|entry| entry.expect("read entry").file_name())
        .collect();
    assert!(
        after_ro.is_empty(),
        "read-only %FF connect must not create files: {after_ro:?}"
    );
}

#[tokio::test]
async fn read_only_connect_rejects_memory_database() {
    // Reviewer seq 927/934 (Branch A: fail closed): `sqlite::memory:` must
    // not panic the read-only rewrite, and must not open either — this
    // stack's SQLite does not block writes on in-memory databases despite
    // `mode=ro` (pinned by
    // `memory_readonly_flag_does_not_block_writes_on_this_stack`), so the
    // fail-closed configuration error is the read-only promise kept.
    use qid_core::error::QidError;
    use qid_storage::AnyRepository;
    match AnyRepository::connect_read_only("sqlite::memory:").await {
        Ok(_) => panic!("read-only :memory: connect must fail closed"),
        Err(QidError::Config { message }) => assert!(
            message.contains("in-memory"),
            "memory rejection must name the unsupported target, got: {message}"
        ),
        Err(err) => panic!(":memory: must be a config error, got: {err:?}"),
    }
    // The direct `SqlRepository` boundary rejects it too, likewise without
    // panic and before connecting.
    let err = match qid_storage::SqlRepository::connect_read_only("sqlite::memory:").await {
        Ok(_) => panic!("SqlRepository read-only :memory: connect must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("in-memory"),
        "memory rejection must name the unsupported target, got: {err}"
    );
}

#[tokio::test]
async fn read_only_connect_rejects_named_memory_database() {
    // Reviewer seq 931/934 (Branch A: fail closed): `mode=memory` with a
    // filename addresses a named shared in-memory database. The read-only
    // connect must reject it (not force `mode=ro` onto the same-named disk
    // path and not emit a writable `mode=memory&mode=ro` open): it fails
    // with a config error and no file on disk, even when the name resembles
    // a path.
    use qid_core::error::QidError;
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create named-memory fixture dir");
    let named = dir.path().join("named.db");
    let url = format!("sqlite:{}?mode=memory&cache=shared", named.display());
    match AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("read-only named-memory connect must fail closed"),
        Err(QidError::Config { message }) => assert!(
            message.contains("in-memory"),
            "memory rejection must name the unsupported target, got: {message}"
        ),
        Err(err) => panic!("named-memory must be a config error, got: {err:?}"),
    }
    assert!(
        !named.exists(),
        "read-only named-memory connect must not create {named:?}"
    );

    // Same shape without `cache=shared`: still a memory target, still
    // rejected, still no file.
    let default_cache = dir.path().join("plain.db");
    let url = format!("sqlite:{}?mode=memory", default_cache.display());
    match AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("read-only mode=memory connect must fail closed"),
        Err(QidError::Config { .. }) => {}
        Err(err) => panic!("mode=memory must be a config error, got: {err:?}"),
    }
    assert!(
        !default_cache.exists(),
        "read-only mode=memory connect must not create {default_cache:?}"
    );
}

#[tokio::test]
async fn read_only_connect_rejects_memory_target_leaving_disk_file_intact() {
    // Reviewer seq 931/934 (Branch A: fail closed): with a same-named disk
    // file pre-seeded with a marker realm, the read-only `mode=memory`
    // connect must fail closed BEFORE opening anything — the disk file stays
    // byte-identical and still serves the marker through a read-only disk
    // open afterwards. The rejection happens before connect, so the writer
    // seeding is untouched by construction.
    use qid_core::error::QidError;
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create memory-disk fixture dir");
    let named = dir.path().join("named.db");

    // Seed the same-named disk file through the mutating connect.
    let disk_url = format!("sqlite:{}?mode=rwc", named.display());
    let seeded = SqlRepository::connect(&disk_url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded
        .create_realm(
            &TenantId::from("tenant-memory-disk"),
            &RealmId::from("realm-memory-disk"),
            "https://memory-disk.example.com",
            None,
        )
        .await
        .expect("seed realm failed");
    seeded.close().await;
    let disk_snapshot = std::fs::read(&named).expect("snapshot disk file");

    // The read-only memory connect fails closed without opening anything.
    let memory_url = format!("sqlite:{}?mode=memory&cache=shared", named.display());
    match AnyRepository::connect_read_only(&memory_url).await {
        Ok(_) => panic!("read-only named-memory connect must fail closed"),
        Err(QidError::Config { message }) => assert!(
            message.contains("in-memory"),
            "memory rejection must name the unsupported target, got: {message}"
        ),
        Err(err) => panic!("named-memory must be a config error, got: {err:?}"),
    }
    // So does the direct `SqlRepository` boundary, likewise before connect.
    let err = match qid_storage::SqlRepository::connect_read_only(&memory_url).await {
        Ok(_) => panic!("SqlRepository read-only named-memory connect must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("in-memory"),
        "memory rejection must name the unsupported target, got: {err}"
    );

    // The disk file is byte-identical and still serves the marker through
    // a read-only disk open.
    assert_eq!(
        std::fs::read(&named).expect("re-read disk file"),
        disk_snapshot,
        "rejected memory connect must not mutate the same-named disk file"
    );
    let disk_ro = AnyRepository::connect_read_only(&disk_url)
        .await
        .expect("read-only disk connect failed");
    assert_eq!(
        disk_ro
            .get_realm_issuer(&RealmId::from("realm-memory-disk"))
            .await
            .expect("read marker failed"),
        Some("https://memory-disk.example.com".to_string())
    );
}

#[tokio::test]
async fn memory_readonly_flag_does_not_block_writes_on_this_stack() {
    // Step-1 evidence for reviewer seq 934, kept as the durable regression:
    // using raw sqlx, open TWO handles to the same shared-cache in-memory
    // database via the `file:` URI form — the writer as
    // `sqlite:file:{name}?mode=memory&cache=shared` and a second handle with
    // `mode=memory&mode=ro` added — and insert via the second handle. On
    // this stack (sqlx-sqlite 0.9.1 / this SQLite build) the second-handle
    // write SUCCEEDS: `mode=ro` does not engine-block writes on the shared
    // in-memory database (unlike disk databases, where the same flag fails
    // with `attempt to write a readonly database`). That is why the
    // read-only path fails closed on memory targets instead of emitting
    // `mode=memory&mode=ro`.
    //
    // Only `file:` URIs share a `mode=memory` database across connections:
    // sqlx hands the post-`sqlite:` database string to SQLite verbatim as
    // the filename, and with a plain path (`sqlite:{dir}/live.db?...`) every
    // pooled connection opens a private in-memory database. The `file:` name
    // is unique per test run so parallel tests never share a database. Both
    // pools stay open for the whole test so the shared database outlives
    // each handle.
    let name = format!(
        "seq934_pin_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos()
    );
    let writer_url = format!("sqlite:file:{name}?mode=memory&cache=shared");
    let ro_url = format!("sqlite:file:{name}?mode=memory&mode=ro&cache=shared");
    let writer = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&writer_url)
        .await
        .expect("shared-memory writer connect failed");
    sqlx::query("CREATE TABLE t (x TEXT PRIMARY KEY)")
        .execute(&writer)
        .await
        .expect("create table via writer failed");
    sqlx::query("INSERT INTO t (x) VALUES ('seed')")
        .execute(&writer)
        .await
        .expect("seed via writer failed");

    // The `mode=ro` second handle joins the SAME database: it sees the seed.
    let read_only = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&ro_url)
        .await
        .expect("shared-memory mode=ro connect failed");
    let rows: Vec<(String,)> = sqlx::query_as("SELECT x FROM t ORDER BY x")
        .fetch_all(&read_only)
        .await
        .expect("read seed via mode=ro handle failed");
    assert_eq!(rows, vec![("seed".to_string(),)]);

    // ... but the engine does NOT block its writes: the insert succeeds and
    // is visible to the writer. A read-only path that emitted this URL would
    // hand back a writable repository, hence the fail-closed rejection.
    let affected = sqlx::query("INSERT INTO t (x) VALUES ('via_ro')")
        .execute(&read_only)
        .await
        .expect("write via mode=ro handle must succeed on this stack (the engine limitation)")
        .rows_affected();
    assert_eq!(affected, 1);
    let rows: Vec<(String,)> = sqlx::query_as("SELECT x FROM t ORDER BY x")
        .fetch_all(&writer)
        .await
        .expect("re-read via writer failed");
    assert_eq!(rows, vec![("seed".to_string(),), ("via_ro".to_string(),)]);
    writer.close().await;
    read_only.close().await;
}

#[tokio::test]
async fn read_only_connect_rejects_shared_memory_leaving_writer_intact() {
    // Reviewer seq 934 (Branch A: fail closed): with a live writer holding
    // the shared-cache in-memory database open (seeded with a marker realm),
    // the read-only connect must fail closed BEFORE opening anything — both
    // through `SqlRepository` and `AnyRepository` — with a config error
    // naming the unsupported target. No disk file materializes, and the
    // writer's marker still reads afterwards (the rejection never touched
    // the shared database).
    use qid_core::error::QidError;
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create shared-memory fixture dir");
    let live = dir.path().join("live.db");
    // `file:` URI form: only `file:` URIs share a `mode=memory` database
    // across connections (see the regression above); a plain path would give
    // every pooled connection a private database.
    let url = format!("sqlite:file:{}?mode=memory&cache=shared", live.display());

    // The writer holds the shared in-memory database open; migration and
    // seeding run through the ordinary mutating connect.
    let writer = SqlRepository::connect(&url)
        .await
        .expect("writer connect failed");
    writer.migrate().await.expect("writer migrate failed");
    writer
        .create_realm(
            &TenantId::from("tenant-shared-memory"),
            &RealmId::from("realm-shared-memory"),
            "https://shared-memory.example.com",
            None,
        )
        .await
        .expect("seed realm failed");

    // Both read-only boundaries fail closed before opening anything.
    let err = match qid_storage::SqlRepository::connect_read_only(&url).await {
        Ok(_) => panic!("SqlRepository read-only shared-memory connect must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("in-memory"),
        "memory rejection must name the unsupported target, got: {err}"
    );
    match AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("AnyRepository read-only shared-memory connect must fail closed"),
        Err(QidError::Config { message }) => assert!(
            message.contains("in-memory"),
            "memory rejection must name the unsupported target, got: {message}"
        ),
        Err(err) => panic!("shared-memory must be a config error, got: {err:?}"),
    }

    // Neither handle materializes the filename on disk, and the writer's
    // marker is intact (the failed opens never touched the shared database).
    assert!(
        !live.exists(),
        "shared-memory handles must not create {live:?}"
    );
    assert_eq!(
        writer
            .get_realm_issuer(&RealmId::from("realm-shared-memory"))
            .await
            .expect("re-read marker failed"),
        Some("https://shared-memory.example.com".to_string())
    );
    writer.close().await;
}

#[tokio::test]
async fn read_only_connect_rejects_engine_writes() {
    // `connect_read_only` promises no engine writes: a mutating call
    // through the read-only handle fails with a readonly-class error and
    // leaves the store unchanged (read back via a fresh writer). This
    // covers file-backed stores, where the engine enforces `SQLITE_OPEN_
    // READONLY`. (Shared in-memory databases are not covered here: this
    // build's SQLite does not block writes there despite `mode=ro` — pinned
    // by `memory_readonly_flag_does_not_block_writes_on_this_stack` — so
    // memory targets are rejected as unsupported instead.)
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create read-only-write fixture dir");
    let db_path = dir.path().join("store.db");
    let url = format!("sqlite:{}?mode=rwc", db_path.display());
    let seeded = SqlRepository::connect(&url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded
        .create_realm(
            &TenantId::from("tenant-read-only-write"),
            &RealmId::from("realm-read-only-write"),
            "https://read-only-write.example.com",
            None,
        )
        .await
        .expect("seed realm failed");
    seeded.close().await;

    let read_only = AnyRepository::connect_read_only(&url)
        .await
        .expect("read-only connect failed");
    assert_eq!(
        read_only
            .get_realm_issuer(&RealmId::from("realm-read-only-write"))
            .await
            .expect("read marker failed"),
        Some("https://read-only-write.example.com".to_string())
    );
    let err = match read_only
        .create_realm(
            &TenantId::from("tenant-read-only-write"),
            &RealmId::from("realm-read-only-write-attempt"),
            "https://read-only-write-attempt.example.com",
            None,
        )
        .await
    {
        Ok(()) => panic!("write through the read-only handle must fail"),
        Err(err) => err,
    };
    assert!(
        err.to_string().to_lowercase().contains("readonly"),
        "read-only write must fail with a readonly error, got: {err}"
    );

    // The rejected write left no trace: the marker still reads and the
    // attempted realm is absent through a fresh writer. The read-only
    // handle is dropped first because it holds an exclusive SQLite lock
    // while open (see `connect_read_only`).
    drop(read_only);
    let writer = SqlRepository::connect(&url)
        .await
        .expect("reconnect failed");
    assert_eq!(
        writer
            .get_realm_issuer(&RealmId::from("realm-read-only-write"))
            .await
            .expect("re-read marker failed"),
        Some("https://read-only-write.example.com".to_string())
    );
    assert_eq!(
        writer
            .get_realm_issuer(&RealmId::from("realm-read-only-write-attempt"))
            .await
            .expect("re-read attempted realm failed"),
        None
    );
    writer.close().await;
}

#[tokio::test]
async fn read_only_connect_rejects_unknown_mode_values_as_config() {
    // Reviewer seq 932: the driver rejects unknown `mode` values, so the
    // read-only connect must report a configuration error — even when a
    // valid pair is also present, and even when the disk file exists.
    use qid_core::error::QidError;
    use qid_storage::AnyRepository;
    let dir = tempfile::tempdir().expect("create bad-mode fixture dir");
    let db_path = dir.path().join("store.db");
    let seed_url = format!("sqlite:{}?mode=rwc", db_path.display());
    let seeded = SqlRepository::connect(&seed_url)
        .await
        .expect("seed connect failed");
    seeded.migrate().await.expect("seed migrate failed");
    seeded.close().await;
    assert!(db_path.exists(), "seed must create the store file");

    for query in [
        "mode=typo",
        "mode=rw&mode=typo",
        "mode=typo&mode=ro",
        "mode=",
        "mode=RO",
    ] {
        let url = format!("sqlite:{db_path}?{query}", db_path = db_path.display());
        match AnyRepository::connect_read_only(&url).await {
            Ok(_) => panic!("{query} must be rejected as a configuration error"),
            Err(QidError::Config { .. }) => {}
            Err(err) => panic!("{query} must be a config error, got: {err:?}"),
        }
    }

    // Validation still runs first on memory URLs: `mode=memory&mode=typo`
    // fails as an unknown value (the driver's rejection), not as an
    // unsupported target — both are config errors, so the message must name
    // the unknown value.
    let url = format!("sqlite:{}?mode=memory&mode=typo", db_path.display());
    match AnyRepository::connect_read_only(&url).await {
        Ok(_) => panic!("mode=memory&mode=typo must be rejected"),
        Err(QidError::Config { message }) => assert!(
            message.contains("unknown value"),
            "validation must run before the memory-target check, got: {message}"
        ),
        Err(err) => panic!("mode=memory&mode=typo must be a config error, got: {err:?}"),
    }
}
