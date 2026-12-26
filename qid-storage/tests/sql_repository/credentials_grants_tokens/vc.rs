use super::super::*;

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
    // The first two stores for an issuer get indices 0 and 1, and a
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
    // A repeated insert must not reset a revocation or move its bit.
    repo.revoke_vc_credential("cred-a-1", "account_closed", 500)
        .await
        .unwrap();
    let original = vc_index_record("cred-a-1", ISSUER_A, 300);
    assert!(repo.store_vc_credential_status(&original).await.is_err());
    let retained = repo
        .get_vc_credential_status("cred-a-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        retained,
        VcCredentialStatusRecord {
            status_list_index: Some(0),
            revoked: true,
            revocation_reason: Some("account_closed".into()),
            revoked_at: Some(500),
            ..original
        }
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
    // The listing is issuer-scoped and follows index order.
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
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vc.json");
    let repo = FileRepository::new(path.to_str().expect("test path is not UTF-8"))
        .await
        .expect("file repository creation failed");
    repo.migrate().await.expect("file migration failed");
    assert_vc_status_list_index_semantics(&repo).await;
    drop(repo);
    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        reopened
            .get_vc_credential_status("cred-a-3")
            .await
            .unwrap()
            .unwrap()
            .status_list_index,
        Some(2)
    );
    drop(reopened);
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    document["store"]["vc_credential_statuses"]["cred-a-3"]["status_list_index"] =
        serde_json::json!(0);
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(FileRepository::new(path.to_str().unwrap()).await.is_err());
}
