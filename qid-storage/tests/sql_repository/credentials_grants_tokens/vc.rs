use super::super::*;

fn vc_status_record(credential_id: &str) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: credential_id.to_string(),
        realm_id: "realm-vc".to_string(),
        subject: "user-vc".to_string(),
        issuer: "https://id.example.com".to_string(),
        status_list_uri: format!("https://id.example.com/vc/v1/status/{credential_id}"),
        issued_at: 1_000,
        expires_at: 2_000,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    }
}

#[tokio::test]

async fn test_vc_credential_status_crud_and_revocation() {
    let repo = sql_repo().await;
    let status = vc_status_record("credential-sql");

    repo.store_vc_credential_status(&status)
        .await
        .expect("store VC credential status failed");
    let fetched = repo
        .get_vc_credential_status("credential-sql")
        .await
        .unwrap()
        .expect("VC credential status not found");
    assert_eq!(fetched.subject, "user-vc");
    assert!(!fetched.revoked);

    repo.revoke_vc_credential("credential-sql", "account_closed", 1_500)
        .await
        .expect("revoke VC credential failed");
    let revoked = repo
        .get_vc_credential_status("credential-sql")
        .await
        .unwrap()
        .expect("revoked VC credential status not found");
    assert!(revoked.revoked);
    assert_eq!(revoked.revocation_reason.as_deref(), Some("account_closed"));
    assert_eq!(revoked.revoked_at, Some(1_500));
    // Statuses are insert-only: re-storing an identifier fails on every backend.
    let duplicate = repo.store_vc_credential_status(&status).await;
    assert!(
        duplicate.is_err(),
        "duplicate credential status must fail closed"
    );
}

#[tokio::test]

async fn test_file_vc_credential_status_round_trip() {
    let path = std::env::temp_dir().join(format!("qid-file-vc-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    let status = vc_status_record("credential-file");

    repo.store_vc_credential_status(&status)
        .await
        .expect("store file VC credential status failed");
    repo.revoke_vc_credential("credential-file", "user_request", 1_600)
        .await
        .expect("revoke file VC credential failed");
    let revoked = repo
        .get_vc_credential_status("credential-file")
        .await
        .unwrap()
        .expect("file VC credential status not found");

    assert!(revoked.revoked);
    assert_eq!(revoked.revocation_reason.as_deref(), Some("user_request"));
    assert_eq!(revoked.revoked_at, Some(1_600));
    // Statuses are insert-only: re-storing an identifier fails on every backend.
    let duplicate = repo.store_vc_credential_status(&status).await;
    assert!(
        duplicate.is_err(),
        "duplicate credential status must fail closed"
    );
}

fn vc_index_record(credential_id: &str, issuer: &str, issued_at: u64) -> VcCredentialStatusRecord {
    VcCredentialStatusRecord {
        credential_id: credential_id.to_string(),
        realm_id: "realm-vc-index".to_string(),
        subject: format!("user-{credential_id}"),
        issuer: issuer.to_string(),
        status_list_uri: format!("https://id.example.com/vc/v1/status/{credential_id}"),
        issued_at,
        expires_at: issued_at + 1_000,
        revoked: false,
        revocation_reason: None,
        revoked_at: None,
        status_list_index: None,
    }
}

/// Per-issuer index allocation, duplicate stability and issuer-scoped listing.
async fn assert_vc_status_list_index_semantics(repo: &impl VcRepository) {
    const ISSUER_A: &str = "https://index-a.example.com";
    const ISSUER_B: &str = "https://index-b.example.com";
    // `issued_at` is deliberately out of index order so the listing proves
    // index ordering rather than timestamp ordering.
    for (credential_id, issuer, issued_at) in [
        ("cred-a-1", ISSUER_A, 300),
        ("cred-a-2", ISSUER_A, 100),
        ("cred-b-1", ISSUER_B, 200),
    ] {
        repo.store_vc_credential_status(&vc_index_record(credential_id, issuer, issued_at))
            .await
            .unwrap_or_else(|error| panic!("store {credential_id} failed: {error:?}"));
    }
    // (i) the first two stores for an issuer get indices 0 and 1, and a
    // different issuer restarts at 0.
    for (credential_id, expected) in [("cred-a-1", 0), ("cred-a-2", 1), ("cred-b-1", 0)] {
        let fetched = repo
            .get_vc_credential_status(credential_id)
            .await
            .unwrap_or_else(|error| panic!("get {credential_id} failed: {error:?}"))
            .unwrap_or_else(|| panic!("{credential_id} not found"));
        assert_eq!(
            fetched.status_list_index,
            Some(expected),
            "{credential_id} has the wrong status list index"
        );
    }
    // (ii) re-storing the same credential ID fails and keeps its index.
    let duplicate = repo
        .store_vc_credential_status(&vc_index_record("cred-a-1", ISSUER_A, 300))
        .await;
    assert!(
        duplicate.is_err(),
        "duplicate credential status must fail closed"
    );
    let retained = repo
        .get_vc_credential_status("cred-a-1")
        .await
        .expect("get after duplicate failed")
        .expect("cred-a-1 not found after duplicate");
    assert_eq!(
        retained.status_list_index,
        Some(0),
        "duplicate store must not reallocate the index"
    );
    // The refused duplicate consumes no index: the next store continues at 2.
    repo.store_vc_credential_status(&vc_index_record("cred-a-3", ISSUER_A, 400))
        .await
        .expect("store cred-a-3 failed");
    let third = repo
        .get_vc_credential_status("cred-a-3")
        .await
        .expect("get cred-a-3 failed")
        .expect("cred-a-3 not found");
    assert_eq!(third.status_list_index, Some(2));
    // (iv) the listing is issuer-scoped and follows index order.
    let listed = repo
        .list_vc_credential_statuses_by_issuer(ISSUER_A)
        .await
        .expect("list issuer A failed");
    let ids: Vec<&str> = listed
        .iter()
        .map(|record| record.credential_id.as_str())
        .collect();
    assert_eq!(ids, ["cred-a-1", "cred-a-2", "cred-a-3"]);
    let listed_b = repo
        .list_vc_credential_statuses_by_issuer(ISSUER_B)
        .await
        .expect("list issuer B failed");
    assert_eq!(listed_b.len(), 1);
    assert_eq!(listed_b[0].credential_id, "cred-b-1");
    assert!(
        repo.list_vc_credential_statuses_by_issuer("https://unknown.example.com")
            .await
            .expect("list unknown issuer failed")
            .is_empty()
    );
}

#[tokio::test]

async fn test_vc_status_list_index_semantics_sql() {
    let repo = sql_repo().await;
    assert_vc_status_list_index_semantics(&repo).await;
}

#[tokio::test]

async fn test_vc_status_list_index_semantics_file() {
    let path = std::env::temp_dir().join(format!("qid-file-vc-index-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    assert_vc_status_list_index_semantics(&repo).await;
}

#[tokio::test]

async fn test_vc_status_list_index_legacy_row_loads_without_index_sql() {
    let url = db_url();
    let repo = SqlRepository::connect(&url).await.expect("connect failed");
    repo.migrate().await.expect("migration failed");
    // A row written before the index column existed carries NULL, mirroring
    // the pre-migration schema where the column is absent.
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("open legacy fixture pool failed");
    for (credential_id, issued_at) in [
        ("cred-legacy-b", 100),
        ("cred-legacy-a", 100),
        ("cred-legacy-c", 50),
    ] {
        sqlx::query(
            "INSERT INTO vc_credential_statuses (credential_id, realm_id, subject, issuer, status_list_uri, issued_at, expires_at, revoked, revocation_reason, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(credential_id)
        .bind("realm-vc-index")
        .bind(format!("user-{credential_id}"))
        .bind("https://legacy.example.com")
        .bind(format!("https://id.example.com/vc/v1/status/{credential_id}"))
        .bind(issued_at)
        .bind(issued_at + 1_000)
        .bind(0)
        .bind(None::<String>)
        .bind(None::<i64>)
        .execute(&pool)
        .await
        .expect("insert legacy VC credential status failed");
    }
    pool.close().await;
    // (iii) a legacy record without an index still loads via get.
    let legacy = repo
        .get_vc_credential_status("cred-legacy-a")
        .await
        .expect("get legacy VC credential status failed")
        .expect("legacy VC credential status not found");
    assert_eq!(legacy.status_list_index, None);
    // Index-less records sort last, ordered by issued_at then credential ID.
    repo.store_vc_credential_status(&vc_index_record(
        "cred-new",
        "https://legacy.example.com",
        400,
    ))
    .await
    .expect("store indexed VC credential status failed");
    let listed = repo
        .list_vc_credential_statuses_by_issuer("https://legacy.example.com")
        .await
        .expect("list legacy issuer failed");
    let ids: Vec<&str> = listed
        .iter()
        .map(|record| record.credential_id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "cred-new",
            "cred-legacy-c",
            "cred-legacy-a",
            "cred-legacy-b"
        ]
    );
    repo.close().await;
}

#[tokio::test]

async fn test_vc_status_list_index_legacy_json_loads_file() {
    // (iii) JSON written before the field existed deserializes with no index;
    // this is exactly what the file backend loads from an old store file.
    let legacy: VcCredentialStatusRecord = serde_json::from_value(serde_json::json!({
        "credential_id": "cred-legacy",
        "realm_id": "realm-vc-index",
        "subject": "user-cred-legacy",
        "issuer": "https://legacy-file.example.com",
        "status_list_uri": "https://id.example.com/vc/v1/status/cred-legacy",
        "issued_at": 100,
        "expires_at": 1_100,
        "revoked": false
    }))
    .expect("legacy VC credential status JSON must deserialize");
    assert_eq!(legacy.status_list_index, None);
    let path = std::env::temp_dir().join(format!("qid-file-vc-legacy-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    repo.store_vc_credential_status(&legacy)
        .await
        .expect("store legacy VC credential status failed");
    let fetched = repo
        .get_vc_credential_status("cred-legacy")
        .await
        .expect("get legacy file VC credential status failed")
        .expect("legacy file VC credential status not found");
    assert_eq!(fetched.status_list_index, Some(0));
    // The assignment survives a file reload.
    drop(repo);
    let reopened = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository reopen failed");
    let reloaded = reopened
        .get_vc_credential_status("cred-legacy")
        .await
        .expect("get reopened legacy file VC credential status failed")
        .expect("reopened legacy file VC credential status not found");
    assert_eq!(reloaded.status_list_index, Some(0));
}
