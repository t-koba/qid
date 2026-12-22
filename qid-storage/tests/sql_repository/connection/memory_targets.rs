use super::super::*;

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
