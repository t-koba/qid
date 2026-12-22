use super::super::*;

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
