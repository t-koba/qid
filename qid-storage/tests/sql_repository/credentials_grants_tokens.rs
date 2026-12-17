use super::*;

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
async fn test_password_credential_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-p".into(),
        "https://id.example.com/realms/p",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-pwd".to_string(),
        realm_id: "realm-p".to_string(),
        email: Some("pwd@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let cred = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$testhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&cred)
        .await
        .expect("store credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("credential not found");
    assert_eq!(fetched.algorithm, "argon2id");

    let updated = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$updatedhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&updated)
        .await
        .expect("update credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("updated credential not found");
    assert_eq!(fetched.hash, updated.hash);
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

#[tokio::test]
async fn test_session_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-s".into(),
        "https://id.example.com/realms/s",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-sess".to_string(),
        realm_id: "realm-s".to_string(),
        email: Some("sess@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let session = Session {
        id: "sess-1".to_string(),
        realm_id: "realm-s".to_string(),
        user_id: "user-sess".to_string(),
        auth_time: 1000,
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        idle_expires_at: 2000,
        absolute_expires_at: 10000,
        revoked: false,
        created_at: 1000,
        cnf: None,
    };
    repo.create_session(&session)
        .await
        .expect("create session failed");
    let fetched = repo
        .get_session("sess-1")
        .await
        .unwrap()
        .expect("session not found");
    assert_eq!(fetched.user_id, "user-sess");
    repo.revoke_session("sess-1", None).await.unwrap();
    let after_revoke = repo.get_session("sess-1").await.unwrap().unwrap();
    assert!(after_revoke.revoked);
}

#[tokio::test]
async fn test_authorization_code_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-ac".into(),
        "https://id.example.com/realms/ac",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-1".into(),
        realm_id: "realm-ac".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-1", "realm-ac", "client-1",
    ))
    .await
    .unwrap();
    let code = AuthorizationCode {
        client_registration_id: Some("client-1".to_string()),
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "abc123".to_string(),
        client_id: "client-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "realm-ac".to_string(),
        redirect_uri: "https://app.example.com/callback".to_string(),
        state: Some("state-1".to_string()),
        nonce: Some("nonce-1".to_string()),
        auth_time: Some(900),
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["pwd".to_string()],
        code_challenge: Some("challenge".to_string()),
        code_challenge_method: Some("S256".to_string()),
        scopes: vec!["openid".to_string(), "profile".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([{"type":"payment"}])),
        expires_at: 2000,
        used: false,
        created_at: 1000,
        session_id: None,
        dpop_jkt: None,
    };
    repo.create_authorization_code(&code)
        .await
        .expect("create auth code failed");
    let fetched = repo
        .get_authorization_code("abc123")
        .await
        .unwrap()
        .expect("code not found");
    assert_eq!(fetched.scopes, vec!["openid", "profile"]);
    assert_eq!(fetched.state.as_deref(), Some("state-1"));
    assert_eq!(fetched.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(fetched.auth_time, Some(900));
    assert_eq!(fetched.acr.as_deref(), Some("urn:qid:acr:password"));
    assert_eq!(fetched.amr, vec!["pwd"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([{"type":"payment"}]))
    );
    repo.mark_authorization_code_used(&code).await.unwrap();
    let used = repo
        .get_authorization_code("abc123")
        .await
        .unwrap()
        .unwrap();
    assert!(used.used);
}

#[tokio::test]
async fn test_device_authorization_grant_polling_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-device".into(),
        "https://id.example.com/realms/device",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-device".into(),
        realm_id: "realm-device".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    repo.create_client(&sample_cross_realm_client(
        "device-client",
        "realm-device",
        "device-client",
    ))
    .await
    .unwrap();
    let grant = DeviceAuthorizationGrant {
        client_registration_id: Some("device-client".to_string()),
        resource: Vec::new(),
        audience: Vec::new(),
        device_code_hash: "device-code-hash".to_string(),
        user_code: "QID-DEVICE".to_string(),
        client_id: "device-client".to_string(),
        realm_id: "realm-device".to_string(),
        scopes: vec!["api".to_string()],
        user_id: None,
        expires_at: 2000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1000,
    };
    repo.store_device_authorization_grant(&grant)
        .await
        .expect("store device grant failed");

    repo.record_device_authorization_poll("device-code-hash", 1100, 10)
        .await
        .expect("record device poll failed");
    let polled = repo
        .get_device_authorization_grant("device-code-hash")
        .await
        .unwrap()
        .expect("device grant not found");
    assert_eq!(polled.last_poll_at, Some(1100));
    assert_eq!(polled.poll_interval_seconds, 10);

    repo.approve_device_authorization_grant("QID-DEVICE", "user-device", 1200)
        .await
        .unwrap();
    let approved = repo
        .get_device_authorization_grant("device-code-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.user_id.as_deref(), Some("user-device"));
    assert_eq!(approved.approved_at, Some(1200));

    repo.consume_device_authorization_grant("device-code-hash")
        .await
        .unwrap();
    let consumed = repo
        .get_device_authorization_grant("device-code-hash")
        .await
        .unwrap()
        .unwrap();
    assert!(consumed.consumed);
}

#[tokio::test]
async fn test_backchannel_authentication_grant_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-ciba".into(),
        "https://id.example.com/realms/ciba",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-ciba".into(),
        realm_id: "realm-ciba".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();

    repo.create_client(&sample_cross_realm_client(
        "ciba-client",
        "realm-ciba",
        "ciba-client",
    ))
    .await
    .unwrap();
    let grant = BackchannelAuthenticationGrant {
        client_registration_id: Some("ciba-client".to_string()),
        resource: Vec::new(),
        audience: Vec::new(),
        auth_req_id_hash: "auth-req-hash".to_string(),
        client_id: "ciba-client".to_string(),
        realm_id: "realm-ciba".to_string(),
        login_hint: "user@example.com".to_string(),
        binding_message: Some("login-123".to_string()),
        scopes: vec!["openid".to_string()],
        user_id: None,
        expires_at: 2000,
        approved_at: None,
        consumed: false,
        last_poll_at: None,
        poll_interval_seconds: 5,
        created_at: 1000,
    };
    repo.store_backchannel_authentication_grant(&grant)
        .await
        .expect("store CIBA grant failed");

    let fetched = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .expect("CIBA grant not found");
    assert_eq!(fetched.login_hint, "user@example.com");
    assert_eq!(fetched.binding_message.as_deref(), Some("login-123"));
    assert_eq!(fetched.scopes, vec!["openid"]);
    assert!(fetched.approved_at.is_none());
    assert_eq!(fetched.poll_interval_seconds, 5);

    repo.record_backchannel_authentication_poll("auth-req-hash", 1100, 10)
        .await
        .expect("record CIBA poll failed");
    let polled = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(polled.last_poll_at, Some(1100));
    assert_eq!(polled.poll_interval_seconds, 10);

    repo.approve_backchannel_authentication_grant("auth-req-hash", "user-ciba", 1500)
        .await
        .unwrap();
    let approved = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(approved.user_id.as_deref(), Some("user-ciba"));
    assert_eq!(approved.approved_at, Some(1500));

    repo.consume_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap();
    let consumed = repo
        .get_backchannel_authentication_grant("auth-req-hash")
        .await
        .unwrap()
        .unwrap();
    assert!(consumed.consumed);
}

fn test_family(
    id: &str,
    user_id: &str,
    realm_id: &str,
    hash: &str,
    issued_at: u64,
    deadline: Option<u64>,
) -> qid_core::models::TokenFamily {
    qid_core::models::TokenFamily {
        client_registration_id: Some("client-1".to_string()),
        userinfo_verified_claims: None,
        id: id.to_string(),
        user_id: user_id.to_string(),
        client_id: "client-1".to_string(),
        realm_id: realm_id.to_string(),
        current_refresh_hash: hash.to_string(),
        scopes: Vec::new(),
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        audience: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        sender_constraint: None,
        issued_at,
        refresh_expires_at: deadline,
        session_id: None,
        pairwise_subject: None,
        revoked: false,
    }
}

#[tokio::test]
async fn test_token_family_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-tf".into(),
        "https://id.example.com/realms/tf",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-tf".to_string(),
        realm_id: "realm-tf".to_string(),
        email: Some("tf@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.create_client(&sample_cross_realm_client(
        "client-1", "realm-tf", "client-1",
    ))
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "sess-1".into(),
        realm_id: "realm-tf".into(),
        user_id: "user-tf".into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 5_000,
        absolute_expires_at: 5_000,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
    .await
    .unwrap();
    let mut family = test_family("tf-1", "user-tf", "realm-tf", "hash1", 1000, Some(4600));
    family.session_id = Some("sess-1".to_string());
    family.scopes = vec!["read".to_string(), "write".to_string()];
    family.auth_time = Some(1234);
    family.acr = Some("urn:qid:acr:password".to_string());
    family.amr = vec!["pwd".to_string()];
    family.audience = vec!["api://orders".to_string()];
    family.resource = vec!["https://api.example.com/orders".to_string()];
    family.authorization_details = Some(serde_json::json!([
        {"type":"payment_initiation","actions":["read"]}
    ]));
    family.sender_constraint = Some(serde_json::json!({"jkt":"refresh-thumbprint"}));
    repo.create_token_family(&family)
        .await
        .expect("create token family failed");
    let fetched = repo
        .get_token_family("tf-1")
        .await
        .unwrap()
        .expect("family not found");
    assert_eq!(fetched.current_refresh_hash, "hash1");
    assert_eq!(
        fetched.scopes,
        vec!["read".to_string(), "write".to_string()]
    );
    assert_eq!(fetched.auth_time, Some(1234));
    assert_eq!(fetched.refresh_expires_at, Some(4600));
    assert_eq!(fetched.session_id, Some("sess-1".to_string()));
    assert_eq!(fetched.acr, Some("urn:qid:acr:password".to_string()));
    assert_eq!(fetched.amr, vec!["pwd".to_string()]);
    assert_eq!(fetched.audience, vec!["api://orders"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com/orders"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([
            {"type":"payment_initiation","actions":["read"]}
        ]))
    );
    assert_eq!(
        fetched.sender_constraint,
        Some(serde_json::json!({"jkt":"refresh-thumbprint"}))
    );
    repo.update_token_family_refresh_hash("tf-1", "realm-tf", "hash1", "hash2", 4600)
        .await
        .unwrap();
    let updated = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert_eq!(updated.current_refresh_hash, "hash2");
    assert_eq!(updated.refresh_expires_at, Some(4600));
    repo.revoke_token_family("tf-1", &family.realm_id)
        .await
        .unwrap();
    let revoked = repo.get_token_family("tf-1").await.unwrap().unwrap();
    assert!(revoked.revoked);
}

#[tokio::test]
async fn test_access_token_crud() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-at".into(),
        "https://id.example.com/realms/at",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-at".to_string(),
        realm_id: "realm-at".to_string(),
        email: Some("at@example.com".to_string()),
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let token = AccessToken {
        jti: "jti-1".to_string(),
        family_id: None,
        user_id: "user-at".to_string(),
        client_id: "client-1".to_string(),
        client_registration_id: None,
        realm_id: "realm-at".to_string(),
        scopes: vec!["api".to_string()],
        audience: vec!["client-1".to_string()],
        resource: vec!["https://api.example.com".to_string()],
        authorization_details: Some(serde_json::json!([{"type":"account_information"}])),
        cnf: Some(serde_json::json!({"jkt":"thumbprint"})),
        auth_time: Some(900),
        acr: Some("urn:qid:acr:phishing-resistant".to_string()),
        amr: vec!["webauthn".to_string()],
        nonce: Some("nonce-1".to_string()),
        sender_constraint: Some(serde_json::json!({"jkt":"thumbprint"})),
        pairwise_subject: None,
        token_format: qid_core::models::TokenFormat::Jwt,
        expires_at: 2000,
        revoked: false,
        issued_at: 1000,
    };
    repo.create_access_token(&token)
        .await
        .expect("create access token failed");
    let fetched = repo
        .get_access_token("jti-1")
        .await
        .unwrap()
        .expect("token not found");
    assert_eq!(fetched.scopes, vec!["api"]);
    assert_eq!(fetched.audience, vec!["client-1"]);
    assert_eq!(fetched.resource, vec!["https://api.example.com"]);
    assert_eq!(
        fetched.authorization_details,
        Some(serde_json::json!([{"type":"account_information"}]))
    );
    assert_eq!(fetched.cnf, Some(serde_json::json!({"jkt":"thumbprint"})));
    assert_eq!(fetched.auth_time, Some(900));
    assert_eq!(
        fetched.acr.as_deref(),
        Some("urn:qid:acr:phishing-resistant")
    );
    assert_eq!(fetched.amr, vec!["webauthn"]);
    assert_eq!(fetched.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(
        fetched.sender_constraint,
        Some(serde_json::json!({"jkt":"thumbprint"}))
    );
    assert_eq!(fetched.token_format, qid_core::models::TokenFormat::Jwt);
    repo.revoke_access_token("jti-1", "realm-at").await.unwrap();
    let revoked = repo.get_access_token("jti-1").await.unwrap().unwrap();
    assert!(revoked.revoked);
}

#[tokio::test]
async fn sql_totp_step_consumption_single_winner() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-totp".into(),
        "https://id.example.com/realms/totp",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-totp".to_string(),
        realm_id: "realm-totp".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let credential = TotpCredential {
        id: "totp-1".to_string(),
        user_id: "user-totp".to_string(),
        secret: "JBSWY3DPEHPK3PXP".to_string(),
        algorithm: "SHA1".to_string(),
        digits: 6,
        period: 30,
        enabled: true,
        last_used_step: None,
        created_at: 1000,
    };
    repo.store_totp_credential(&credential).await.unwrap();
    // Two claims for the same step race; exactly one wins.
    let r1 = repo.consume_totp_step(&credential, 100);
    let r2 = repo.consume_totp_step(&credential, 100);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(r1.unwrap() ^ r2.unwrap(), "exactly one step claim must win");
    // A consumed step never wins again; a later step still advances.
    assert!(!repo.consume_totp_step(&credential, 100).await.unwrap());
    assert!(repo.consume_totp_step(&credential, 101).await.unwrap());
    // Unknown credentials fail closed without persisting anything.
    assert!(
        !repo
            .consume_totp_step(
                &TotpCredential {
                    id: "totp-missing".into(),
                    ..credential.clone()
                },
                1
            )
            .await
            .unwrap()
    );
    // Re-storing (enrollment confirmation) upserts instead of conflicting.
    let confirmed = repo
        .get_totp_credential("user-totp")
        .await
        .unwrap()
        .unwrap();
    repo.store_totp_credential(&confirmed).await.unwrap();
    let stored = repo
        .get_totp_credential("user-totp")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_used_step, Some(101));
    assert_eq!(stored.created_at, 1000);
}

#[tokio::test]
async fn sql_refresh_rotation_single_winner() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-race".into(),
        "https://id.example.com/realms/race",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-race".to_string(),
        realm_id: "realm-race".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let now = qid_core::util::now_seconds();
    repo.create_client(&sample_cross_realm_client(
        "client-1",
        "realm-race",
        "client-1",
    ))
    .await
    .unwrap();
    let family = test_family("tf-race", "user-race", "realm-race", "hash-v0", now, None);
    repo.create_token_family(&family).await.unwrap();
    // Both requests read "hash-v0" before either update (barrier after read).
    let r1 =
        repo.update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v1", 7000);
    let r2 =
        repo.update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v2", 7000);
    let (r1, r2) = tokio::join!(r1, r2);
    assert!(
        r1.is_ok() ^ r2.is_ok(),
        "exactly one overlapping rotation must win, got {r1:?} / {r2:?}"
    );
    // Stale expected hash must not rotate again.
    let stale = repo
        .update_token_family_refresh_hash("tf-race", "realm-race", "hash-v0", "hash-v3", 7000)
        .await;
    assert!(stale.is_err(), "stale expected hash must be rejected");
    let stored = repo.get_token_family("tf-race").await.unwrap().unwrap();
    assert_eq!(
        stored.refresh_expires_at,
        Some(7000),
        "rotation must pin the deadline"
    );
}

#[tokio::test]
async fn sql_refresh_rotation_revoked_stays_revoked() {
    let repo = sql_repo().await;
    repo.create_realm(
        &"tenant-1".into(),
        &"realm-rev".into(),
        "https://id.example.com/realms/rev",
        None,
    )
    .await
    .unwrap();
    repo.create_user(&User {
        id: "user-rev".to_string(),
        realm_id: "realm-rev".to_string(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    let now = qid_core::util::now_seconds();
    repo.create_client(&sample_cross_realm_client(
        "client-1",
        "realm-rev",
        "client-1",
    ))
    .await
    .unwrap();
    let family = test_family("tf-revoked", "user-rev", "realm-rev", "hash-v0", now, None);
    repo.create_token_family(&family).await.unwrap();
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    // Revoking twice stays idempotent for concurrent reuse handling.
    repo.revoke_token_family("tf-revoked", &family.realm_id)
        .await
        .unwrap();
    let result = repo
        .update_token_family_refresh_hash("tf-revoked", "realm-rev", "hash-v0", "hash-v1", 7000)
        .await;
    assert!(
        result.is_err(),
        "no successful consumption after revocation"
    );
}
