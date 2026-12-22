use super::super::*;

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
